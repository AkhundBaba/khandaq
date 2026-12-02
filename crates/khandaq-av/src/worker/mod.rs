//! The scan worker: hostile bytes are parsed in a separate, sandboxed,
//! unprivileged process, never in the agent.
//!
//! The agent (SYSTEM / root) keeps what needs privilege or is not parsing:
//! opening and reading the file, its SHA-256, exclusions, the verdict
//! cache, known-bad hash lookups, Authenticode via the OS, clamd, the
//! verdict and every action. What parses untrusted content moves to the
//! worker: YARA-X (rule conditions, the `pe`/`dotnet`/... modules) and the
//! archive and container unpacker (zip, 7z, CAB, ISO, OLE, OneNote), plus
//! the certificate search inside members only the worker sees.
//!
//! # Process
//!
//! The worker is the agent binary itself (`khandaq-agent scan-worker`,
//! configured with [`configure`]), started by [`sandbox`]:
//! - Windows: an AppContainer with no capabilities (no network, no access
//!   to user or system files beyond what every app package may read, low
//!   integrity), in a job object that kills it with the agent, allows no
//!   child process and caps its memory; it also turns off child process
//!   creation for itself.
//! - Linux: `no_new_privs`, its own network (and IPC) namespace when the
//!   agent is root, then `nobody`, no core dumps, no file writes
//!   (`RLIMIT_FSIZE` 0), and a seccomp filter that refuses sockets, exec,
//!   fork, ptrace, mounts, namespaces and opening files for writing.
//! - macOS: started as `nobody` when the agent is root, no core dumps, no
//!   file writes (`RLIMIT_FSIZE` 0); once running it applies a Seatbelt
//!   profile to itself (`sandbox_init`, [`sandbox::MACOS_PROFILE`]): deny by
//!   default, read-only system libraries, no network, no exec or fork, no
//!   Mach services. Limits: there is no parent-death signal (the worker ends
//!   when its stdin closes), `sandbox_init` is deprecated API that Apple may
//!   remove, and the profile cannot be tried here without a Mac.
//!
//! It reads nothing from disk: the agent sends it the compiled rules once
//! ([`Frame::Init`]), then one file's bytes per request.
//!
//! # Protocol (version [`PROTOCOL`])
//!
//! Frames on the worker's stdin/stdout: `"KQ"`, protocol byte, kind byte,
//! payload length (u32 LE), payload. Every length is checked against the
//! kind's limit before anything is read ([`MAX_RESULT`], ...): a worker
//! that answers anything else, too much or too late is killed, and only
//! that item fails ([`RawResult::error`]). The next item starts a new one.
//!
//! # Modes
//!
//! [`Mode::Require`] (the agent's default on every platform) fails
//! closed: when no worker can be started, the items fail unscanned (never
//! "clean") and nothing is parsed in the agent; [`status`] records the
//! outage, the [`check::WorkerStatus`] finding says "scanning is paused",
//! and the hook set with [`on_availability`] lets the agent announce it.
//! [`Mode::Prefer`] (an explicit admin choice) falls back to scanning in the
//! agent, with a warning and [`status`] saying so. [`Mode::Off`] (tests, tools without
//! the agent binary) scans in-process.
//!
//! After a failed start, no new start is tried for [`RETRY_AFTER`]; items
//! in between fail (or fall back) at once instead of each spawning a
//! process that cannot start.

use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::rules::Meta;
use crate::unpack::{self, Limits};

pub mod check;
mod sandbox;
mod serve;

pub use serve::{TEST_CRASH, TEST_HANG, serve};

/// Protocol version in every frame.
pub const PROTOCOL: u8 = 1;
const MAGIC: [u8; 2] = *b"KQ";
/// Largest result frame a worker may send.
pub const MAX_RESULT: u32 = 4 * 1024 * 1024;
/// Largest hello/ready/error frame.
pub const MAX_SMALL: u32 = 64 * 1024;
/// Largest compiled rule set sent at init.
pub const MAX_INIT: u32 = 512 * 1024 * 1024;
/// Largest scan request (header + file bytes).
pub const MAX_SCAN: u32 = 1024 * 1024 * 1024;
/// Caps on what one result may hold, checked by the agent.
const MAX_MATCHES: usize = 20_000;
const MAX_TEXT: usize = 8 * 1024;
/// Idle workers kept for reuse.
const MAX_IDLE: usize = 4;
/// An idle worker older than this is stopped instead of reused.
const IDLE_FOR: Duration = Duration::from_secs(10 * 60);
/// Time a new worker has to say hello and load the rules.
const START_DEADLINE: Duration = Duration::from_secs(60);
/// After a worker failed to start, starts wait this long before trying again.
pub const RETRY_AFTER: Duration = Duration::from_secs(60);
/// Error text of an item refused because no worker could start ([`Mode::Require`]).
pub const UNAVAILABLE: &str = "no scan worker could be started; the file was not scanned";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    Hello = 1,
    Init = 2,
    Ready = 3,
    Scan = 4,
    Result = 5,
    Error = 6,
}

impl Kind {
    fn from(b: u8) -> Option<Self> {
        Some(match b {
            1 => Kind::Hello,
            2 => Kind::Init,
            3 => Kind::Ready,
            4 => Kind::Scan,
            5 => Kind::Result,
            6 => Kind::Error,
            _ => return None,
        })
    }

    /// The most a frame of this kind may carry.
    pub fn limit(self) -> u32 {
        match self {
            Kind::Init => MAX_INIT,
            Kind::Scan => MAX_SCAN,
            Kind::Result => MAX_RESULT,
            Kind::Hello | Kind::Ready | Kind::Error => MAX_SMALL,
        }
    }
}

/// One frame.
#[derive(Debug, PartialEq, Eq)]
pub struct Frame {
    pub kind: Kind,
    pub payload: Vec<u8>,
}

/// Writes one frame.
pub fn write_frame(w: &mut impl Write, kind: Kind, parts: &[&[u8]]) -> io::Result<()> {
    let len: usize = parts.iter().map(|p| p.len()).sum();
    if len > kind.limit() as usize {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{kind:?} frame of {len} bytes is over its limit")));
    }
    w.write_all(&[MAGIC[0], MAGIC[1], PROTOCOL, kind as u8])?;
    w.write_all(&(len as u32).to_le_bytes())?;
    for p in parts {
        w.write_all(p)?;
    }
    w.flush()
}

/// Reads one frame of one of the `expected` kinds; anything else is an error.
pub fn read_frame(r: &mut impl Read, expected: &[Kind]) -> io::Result<Frame> {
    let mut head = [0u8; 8];
    r.read_exact(&mut head)?;
    let bad = |what: String| io::Error::new(io::ErrorKind::InvalidData, what);
    if head[..2] != MAGIC {
        return Err(bad("not a worker frame".into()));
    }
    if head[2] != PROTOCOL {
        return Err(bad(format!("worker protocol {} (this agent speaks {PROTOCOL})", head[2])));
    }
    let kind = Kind::from(head[3]).ok_or_else(|| bad(format!("unknown frame kind {}", head[3])))?;
    if !expected.contains(&kind) {
        return Err(bad(format!("unexpected {kind:?} frame")));
    }
    let len = u32::from_le_bytes([head[4], head[5], head[6], head[7]]);
    if len > kind.limit() {
        return Err(bad(format!("{kind:?} frame of {len} bytes is over its limit")));
    }
    // A peer may advertise a large permitted frame and close after its header.
    // Grow with received bytes so a truncated frame cannot force that allocation.
    let mut payload = Vec::with_capacity((len as usize).min(8 * 1024));
    r.take(u64::from(len)).read_to_end(&mut payload)?;
    if payload.len() != len as usize {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "truncated worker frame payload"));
    }
    Ok(Frame { kind, payload })
}

/// `Hello` from a worker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hello {
    pub protocol: u8,
    pub pid: u32,
    /// What confines it, in words ("AppContainer, job, no child processes").
    pub sandbox: String,
}

/// The header of a `Scan` request; the file's bytes follow it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanHeader {
    /// Name used for `filename` / `extension` (the file name).
    pub name: String,
    /// Full path for `filepath`.
    pub full: String,
    /// Unpack containers.
    pub archives: bool,
    pub limits: Limits,
    /// Look for certificates inside PE members (the known-bad list is not empty).
    pub member_certs: bool,
    /// Lower the worker's priority (scheduled scans).
    pub background: bool,
}

/// One rule that matched, as YARA-X reported it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RawMatch {
    pub rule: String,
    pub namespace: String,
    pub meta: Vec<(String, Meta)>,
    /// Container member that matched.
    pub member: Option<String>,
}

/// What the content scan of one file found, before attribution and verdict.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RawResult {
    pub matches: Vec<RawMatch>,
    /// `(member, sha256)` of every container member, for the known-bad lists.
    pub member_sha256: Vec<(String, String)>,
    /// `(member, sha1 hex)` of certificates found inside PE members.
    pub member_certs: Vec<(String, String)>,
    pub timed_out: bool,
    pub unpacked: Option<unpack::Summary>,
    /// The item could not be scanned (worker crash, timeout, protocol error).
    pub error: Option<String>,
}

impl RawResult {
    pub(crate) fn failed(why: impl Into<String>) -> Self {
        Self { timed_out: true, error: Some(why.into()), ..Default::default() }
    }

    /// Bounds a worker's answer before the agent uses it.
    fn validate(&self) -> Result<(), String> {
        let long = |s: &str| s.len() > MAX_TEXT;
        if self.matches.len() > MAX_MATCHES || self.member_sha256.len() > MAX_MATCHES || self.member_certs.len() > MAX_MATCHES {
            return Err("the worker reported more matches than any file can have".into());
        }
        for m in &self.matches {
            if long(&m.rule) || long(&m.namespace) || m.member.as_deref().is_some_and(long) || m.meta.len() > 64 {
                return Err("the worker reported an oversized match".into());
            }
            if m.meta.iter().any(|(k, v)| long(k) || matches!(v, Meta::Str(s) | Meta::Other(s) if long(s))) {
                return Err("the worker reported oversized rule metadata".into());
            }
        }
        let hex_of = |s: &str, n: usize| s.len() == n && s.bytes().all(|b| b.is_ascii_hexdigit());
        if self.member_sha256.iter().any(|(m, h)| long(m) || !hex_of(h, 64))
            || self.member_certs.iter().any(|(m, h)| long(m) || !hex_of(h, 40))
        {
            return Err("the worker reported a malformed hash".into());
        }
        Ok(())
    }
}

/// YARA-X over `data` and, when asked, over every container member; the
/// same code runs in the worker and (fallback, tests) in the agent.
pub fn content_scan(scanner: &mut yara_x::Scanner<'_>, h: &ScanHeader, data: &[u8]) -> RawResult {
    let mut out = RawResult::default();
    let (matches, t) = yara(scanner, Path::new(&h.name), &h.full, data, None);
    out.matches = matches;
    out.timed_out = t;
    if h.archives {
        let container = h.full.clone();
        let name = h.name.clone();
        let mut timed_out = false;
        let mut matches = Vec::new();
        let mut shas = Vec::new();
        let mut certs = Vec::new();
        let summary = unpack::unpack(&name, data, h.limits, &mut |member, bytes| {
            let virtual_path = format!("{container}{}", member.strip_prefix(name.as_str()).unwrap_or(member));
            let (ms, t) = yara(scanner, Path::new(member), &virtual_path, bytes, Some(member));
            timed_out |= t;
            matches.extend(ms);
            shas.push((member.to_string(), crate::engine::sha256_hex(bytes)));
            if h.member_certs && crate::engine::is_pe(bytes) {
                for sha1 in crate::ioc::certificate_sha1s(bytes) {
                    certs.push((member.to_string(), sha1));
                }
            }
        });
        if summary.kind.is_some() {
            out.timed_out |= timed_out;
            out.matches.extend(matches);
            out.member_sha256 = shas;
            out.member_certs = certs;
            out.unpacked = Some(summary);
        }
    }
    out
}

fn yara(scanner: &mut yara_x::Scanner<'_>, name_path: &Path, full: &str, data: &[u8], member: Option<&str>) -> (Vec<RawMatch>, bool) {
    let name = name_path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let ext = name_path.extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default();
    // Defined at compile time with the same (string) type, so these cannot fail.
    let _ = scanner.set_global("filename", name.as_str());
    let _ = scanner.set_global("filepath", full);
    let _ = scanner.set_global("extension", ext.as_str());
    let mut out = Vec::new();
    match scanner.scan(data) {
        Ok(results) => {
            for rule in results.matching_rules() {
                let meta = rule.metadata().map(|(k, v)| (k.to_string(), crate::engine::meta_value(v))).collect();
                out.push(RawMatch {
                    rule: rule.identifier().into(),
                    namespace: rule.namespace().into(),
                    meta,
                    member: member.map(str::to_string),
                });
            }
            (out, false)
        }
        Err(yara_x::ScanError::Timeout) => (out, true),
        Err(e) => {
            tracing::debug!("{}: {e}", name_path.display());
            (out, false)
        }
    }
}

// ---------------------------------------------------------------- client side

/// Where scanning happens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// In the agent (no worker configured).
    #[default]
    Off,
    /// In a worker; in the agent, with a warning, when none can be started.
    Prefer,
    /// In a worker only; items fail when none can be started.
    Require,
}

/// How to start a worker.
#[derive(Debug, Clone)]
pub struct Launch {
    pub exe: PathBuf,
    pub args: Vec<String>,
    pub mode: Mode,
}

static LAUNCH: Mutex<Option<Launch>> = Mutex::new(None);

/// Sets how workers start (the agent calls this once at start; tests and
/// benchmarks may change it, which stops idle workers and allows a new
/// start at once).
pub fn configure(launch: Launch) {
    *LAUNCH.lock().unwrap_or_else(|e| e.into_inner()) = Some(launch);
    *LAST_FAILED_START.lock().unwrap_or_else(|e| e.into_inner()) = None;
    shutdown_idle();
}

/// Called with `(false, error)` when workers stop being able to start and
/// `(true, "")` when one starts again: only on changes, never per item.
pub type AvailabilityHook = Arc<dyn Fn(bool, &str) + Send + Sync>;

static HOOK: Mutex<Option<AvailabilityHook>> = Mutex::new(None);
static LAST_FAILED_START: Mutex<Option<Instant>> = Mutex::new(None);

/// Sets the hook the agent uses to raise (and clear) the "scanning is
/// paused" notice.
pub fn on_availability(hook: AvailabilityHook) {
    *HOOK.lock().unwrap_or_else(|e| e.into_inner()) = Some(hook);
}

/// Records that a start failed (or worked) and calls the hook on a change.
fn record_start(result: Result<&str, &str>) {
    let changed = {
        let mut st = STATUS.lock().unwrap_or_else(|e| e.into_inner());
        let mut last = LAST_FAILED_START.lock().unwrap_or_else(|e| e.into_inner());
        match result {
            Ok(sandbox) => {
                *last = None;
                st.started += 1;
                st.sandbox = Some(sandbox.to_string());
                st.down_since.take().is_some()
            }
            Err(e) => {
                *last = Some(Instant::now());
                st.last_error = Some(e.to_string());
                if st.down_since.is_none() {
                    st.down_since = Some(khandaq_time::UtcTimestamp::now());
                    true
                } else {
                    false
                }
            }
        }
    };
    if changed {
        let hook = HOOK.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(hook) = hook {
            match result {
                Ok(_) => hook(true, ""),
                Err(e) => hook(false, e),
            }
        }
    }
}

/// A start failed less than [`RETRY_AFTER`] ago: do not try again yet.
fn backing_off() -> bool {
    LAST_FAILED_START.lock().unwrap_or_else(|e| e.into_inner()).is_some_and(|t| t.elapsed() < RETRY_AFTER)
}

/// Starts a worker only to see that one can start (it says hello, then is
/// stopped), for the status check. Returns how it was confined.
pub fn probe() -> Result<String, String> {
    let Some(launch) = launch().filter(|l| l.mode != Mode::Off) else { return Err("the scan worker is turned off".into()) };
    let started = probe_start(&launch);
    record_start(started.as_deref().map_err(String::as_str));
    started
}

fn probe_start(launch: &Launch) -> Result<String, String> {
    let args: Vec<&str> = launch.args.iter().map(String::as_str).collect();
    let (mut child, stdin, stdout) = sandbox::spawn(&launch.exe, &args).map_err(|e| format!("cannot start the scan worker: {e}"))?;
    let (tx, rx) = mpsc::channel();
    let reader = std::thread::Builder::new().name("scan-worker-probe".into()).spawn(move || {
        let mut stdout = stdout;
        let _ = tx.send(read_frame(&mut stdout, &[Kind::Hello]));
    });
    let hello = match reader {
        Ok(_) => match rx.recv_timeout(START_DEADLINE) {
            Ok(Ok(f)) => serde_json::from_slice::<Hello>(&f.payload).map_err(|e| format!("bad worker hello: {e}")),
            Ok(Err(e)) => Err(format!("the worker stopped answering ({e}){}", child.exit_note())),
            Err(_) => Err("the worker did not answer in time".into()),
        },
        Err(e) => Err(format!("cannot start the worker reader: {e}")),
    };
    drop(stdin);
    child.kill();
    let hello = hello?;
    if hello.protocol == PROTOCOL { Ok(hello.sandbox) } else { Err(format!("worker speaks protocol {}", hello.protocol)) }
}

fn launch() -> Option<Launch> {
    LAUNCH.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

pub fn mode() -> Mode {
    launch().map_or(Mode::Off, |l| l.mode)
}

/// What the agent knows about its workers, for status and findings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub mode: Mode,
    /// How the last worker was confined.
    pub sandbox: Option<String>,
    pub started: u64,
    /// Workers killed for crashing, hanging or breaking the protocol.
    pub failed: u64,
    /// Items scanned in the agent because no worker could start (`Prefer`).
    pub in_process_fallbacks: u64,
    /// Items left unscanned because no worker could start (`Require`).
    #[serde(default)]
    pub refused: u64,
    /// Since when no worker could start; `None` while workers start.
    #[serde(default)]
    pub down_since: Option<khandaq_time::UtcTimestamp>,
    pub last_error: Option<String>,
}

static STATUS: Mutex<Status> = Mutex::new(Status {
    mode: Mode::Off,
    sandbox: None,
    started: 0,
    failed: 0,
    in_process_fallbacks: 0,
    refused: 0,
    down_since: None,
    last_error: None,
});

fn note(f: impl FnOnce(&mut Status)) {
    f(&mut STATUS.lock().unwrap_or_else(|e| e.into_inner()));
}

pub fn status() -> Status {
    let mut s = STATUS.lock().unwrap_or_else(|e| e.into_inner()).clone();
    s.mode = mode();
    s
}

/// A running worker.
struct Worker {
    child: sandbox::Child,
    stdin: Box<dyn Write + Send>,
    frames: mpsc::Receiver<io::Result<Frame>>,
    /// Engine version its rules came from.
    version: u32,
    idle_since: Instant,
}

impl Worker {
    fn start(launch: &Launch, rules: &[u8], timeout: Duration, version: u32) -> Result<Self, String> {
        let args: Vec<&str> = launch.args.iter().map(String::as_str).collect();
        let (child, stdin, stdout) = sandbox::spawn(&launch.exe, &args).map_err(|e| format!("cannot start the scan worker: {e}"))?;
        let (tx, frames) = mpsc::channel();
        std::thread::Builder::new()
            .name("scan-worker-reader".into())
            .spawn(move || {
                let mut stdout = stdout;
                loop {
                    let f = read_frame(&mut stdout, &[Kind::Hello, Kind::Ready, Kind::Result, Kind::Error]);
                    let stop = f.is_err();
                    if tx.send(f).is_err() || stop {
                        break;
                    }
                }
            })
            .map_err(|e| format!("cannot start the worker reader: {e}"))?;
        let mut w = Self { child, stdin, frames, version, idle_since: Instant::now() };
        let deadline = Instant::now() + START_DEADLINE;
        let hello = w.recv(deadline, Kind::Hello)?;
        let hello: Hello = serde_json::from_slice(&hello).map_err(|e| format!("bad worker hello: {e}"))?;
        if hello.protocol != PROTOCOL {
            return Err(format!("worker speaks protocol {}", hello.protocol));
        }
        let ms = u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX).to_le_bytes();
        write_frame(&mut w.stdin, Kind::Init, &[&ms, rules]).map_err(|e| format!("cannot send the rules to the worker: {e}"))?;
        w.recv(deadline, Kind::Ready)?;
        tracing::debug!(pid = hello.pid, sandbox = %hello.sandbox, "scan worker ready");
        record_start(Ok(&hello.sandbox));
        Ok(w)
    }

    fn recv(&mut self, deadline: Instant, want: Kind) -> Result<Vec<u8>, String> {
        let wait = deadline.saturating_duration_since(Instant::now());
        match self.frames.recv_timeout(wait) {
            Ok(Ok(f)) if f.kind == want => Ok(f.payload),
            Ok(Ok(f)) if f.kind == Kind::Error => Err(format!("the worker failed: {}", String::from_utf8_lossy(&f.payload))),
            Ok(Ok(f)) => Err(format!("the worker sent {:?} instead of {want:?}", f.kind)),
            Ok(Err(e)) => Err(format!("the worker stopped answering ({e}){}", self.child.exit_note())),
            Err(mpsc::RecvTimeoutError::Timeout) => Err("the worker did not answer in time".into()),
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(format!("the worker exited{}", self.child.exit_note())),
        }
    }

    fn scan(&mut self, header: &ScanHeader, data: &[u8], deadline: Instant) -> Result<RawResult, String> {
        let head = serde_json::to_vec(header).map_err(|e| e.to_string())?;
        let len = (head.len() as u32).to_le_bytes();
        write_frame(&mut self.stdin, Kind::Scan, &[&len, &head, data]).map_err(|e| format!("cannot send the file to the worker: {e}"))?;
        let payload = self.recv(deadline, Kind::Result)?;
        let r: RawResult = serde_json::from_slice(&payload).map_err(|e| format!("bad worker result: {e}"))?;
        r.validate()?;
        Ok(r)
    }
}

static POOL: Mutex<Vec<Worker>> = Mutex::new(Vec::new());

/// A scanner's hold on one worker, returned to the pool when dropped.
#[derive(Default)]
pub struct Lease {
    worker: Option<Worker>,
    /// Starting failed for this scanner: use the fallback from now on.
    unavailable: bool,
}

impl std::fmt::Debug for Lease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Lease").field("worker", &self.worker.as_ref().map(|w| w.child.pid())).finish()
    }
}

/// What [`Lease::scan`] did.
pub enum Scanned {
    /// The worker answered (or failed this item: see `RawResult::error`).
    Done(RawResult),
    /// No worker could start and the mode allows scanning in the agent.
    Fallback,
}

impl Lease {
    /// Scans one item in a worker; `rules` gives the serialized rules when one must start.
    pub fn scan(
        &mut self,
        version: u32,
        rules: &dyn Fn() -> Result<Arc<Vec<u8>>, String>,
        timeout: Duration,
        h: &ScanHeader,
        data: &[u8],
    ) -> Scanned {
        let Some(launch) = launch().filter(|l| l.mode != Mode::Off) else { return Scanned::Fallback };
        let launch = &launch;
        if self.unavailable {
            return self.unavailable_result(launch);
        }
        if self.worker.as_ref().is_some_and(|w| w.version != version) {
            self.worker = None;
        }
        if self.worker.is_none() {
            self.worker = checkout(version);
        }
        if self.worker.is_none() {
            if backing_off() {
                self.unavailable = true;
                return self.unavailable_result(launch);
            }
            let started = rules().and_then(|r| Worker::start(launch, &r, timeout, version));
            match started {
                Ok(w) => self.worker = Some(w),
                Err(e) => {
                    tracing::warn!(error = %e, mode = ?launch.mode, "scan worker unavailable");
                    record_start(Err(&e));
                    self.unavailable = true;
                    return self.unavailable_result(launch);
                }
            }
        }
        let w = self.worker.as_mut().expect("started above");
        // YARA-X stops each scan at `timeout`; members get theirs too, so
        // allow a few of those plus a second per 8 MB, at most 10 minutes.
        let per_size = Duration::from_secs(data.len() as u64 / (8 * 1024 * 1024));
        let deadline = Instant::now() + (timeout.saturating_mul(4) + per_size + Duration::from_secs(10)).min(Duration::from_secs(600));
        match w.scan(h, data, deadline) {
            Ok(r) => Scanned::Done(r),
            Err(e) => {
                // Only this item fails; the worker is killed and replaced on the next one.
                tracing::warn!(file = %h.full, error = %e, "scan worker failed on a file; killed it");
                note(|s| {
                    s.failed += 1;
                    s.last_error = Some(e.clone());
                });
                if let Some(mut w) = self.worker.take() {
                    w.child.kill();
                }
                Scanned::Done(RawResult::failed(e))
            }
        }
    }

    /// Fails closed unless the admin chose `prefer`: the bytes are never
    /// parsed in the agent.
    fn unavailable_result(&self, launch: &Launch) -> Scanned {
        if launch.mode == Mode::Require {
            note(|s| s.refused += 1);
            Scanned::Done(RawResult::failed(UNAVAILABLE))
        } else {
            note(|s| s.in_process_fallbacks += 1);
            Scanned::Fallback
        }
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        if let Some(mut w) = self.worker.take() {
            w.idle_since = Instant::now();
            let mut pool = POOL.lock().unwrap_or_else(|e| e.into_inner());
            if pool.len() < MAX_IDLE {
                pool.push(w);
            } else {
                w.child.kill();
            }
        }
    }
}

fn checkout(version: u32) -> Option<Worker> {
    let mut pool = POOL.lock().unwrap_or_else(|e| e.into_inner());
    pool.retain_mut(|w| {
        let keep = w.version == version && w.idle_since.elapsed() < IDLE_FOR && w.child.running();
        if !keep {
            w.child.kill();
        }
        keep
    });
    pool.pop()
}

/// Stops every idle worker (after a rules update, at agent stop).
pub fn shutdown_idle() {
    for mut w in POOL.lock().unwrap_or_else(|e| e.into_inner()).drain(..) {
        w.child.kill();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_round_trip_and_limits_hold() {
        let mut buf = Vec::new();
        write_frame(&mut buf, Kind::Result, &[b"{}"]).unwrap();
        let f = read_frame(&mut io::Cursor::new(&buf), &[Kind::Result]).unwrap();
        assert_eq!(f, Frame { kind: Kind::Result, payload: b"{}".to_vec() });

        // Wrong kind, protocol, magic and an oversized length are all refused before reading the payload.
        assert!(read_frame(&mut io::Cursor::new(&buf), &[Kind::Hello]).is_err());
        let mut other = buf.clone();
        other[2] = PROTOCOL + 1;
        assert!(read_frame(&mut io::Cursor::new(&other), &[Kind::Result]).unwrap_err().to_string().contains("protocol"));
        let mut junk = buf.clone();
        junk[0] = b'X';
        assert!(read_frame(&mut io::Cursor::new(&junk), &[Kind::Result]).is_err());
        let mut huge = buf[..4].to_vec();
        huge.extend_from_slice(&(MAX_RESULT + 1).to_le_bytes());
        assert!(read_frame(&mut io::Cursor::new(&huge), &[Kind::Result]).unwrap_err().to_string().contains("limit"));
        assert!(write_frame(&mut Vec::new(), Kind::Hello, &[&vec![0u8; MAX_SMALL as usize + 1]]).is_err());
        // A truncated payload is an error, never a short frame.
        assert!(read_frame(&mut io::Cursor::new(&buf[..buf.len() - 1]), &[Kind::Result]).is_err());
    }

    #[test]
    fn truncated_large_frames_only_allocate_for_received_bytes() {
        struct TruncatedFrame(io::Cursor<Vec<u8>>);
        impl Read for TruncatedFrame {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
                assert!(buffer.len() <= 8 * 1024, "allocated an advertised payload before receiving it");
                self.0.read(buffer)
            }
        }
        for kind in [Kind::Init, Kind::Scan, Kind::Result] {
            let mut bytes = vec![MAGIC[0], MAGIC[1], PROTOCOL, kind as u8];
            bytes.extend_from_slice(&kind.limit().to_le_bytes());
            bytes.extend_from_slice(b"short payload");
            let mut reader = TruncatedFrame(io::Cursor::new(bytes));
            assert_eq!(read_frame(&mut reader, &[kind]).unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
        }
    }

    #[test]
    fn oversized_results_are_refused() {
        let mut r = RawResult::default();
        assert!(r.validate().is_ok());
        r.member_sha256.push(("a".into(), "not hex".into()));
        assert!(r.validate().is_err());
        let r = RawResult {
            matches: vec![RawMatch { rule: "x".repeat(MAX_TEXT + 1), namespace: String::new(), meta: vec![], member: None }],
            ..Default::default()
        };
        assert!(r.validate().is_err());
    }
}
