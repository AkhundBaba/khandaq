//! `av.realtime.exec`: block-before-run on Linux, through fanotify.
//!
//! When enabled (`"block_exec": true` in `av.json`, off by default) and
//! running as root, the monitor asks the kernel for `FAN_OPEN_EXEC_PERM`
//! events on every local filesystem: each time a file is opened to be
//! executed, the kernel pauses that process until we answer allow or deny.
//!
//! Marks are per filesystem (`FAN_MARK_FILESYSTEM`, one per superblock), not
//! per mount: a mount mark only covers that one mount, so under systemd's
//! private mount namespace (`ProtectSystem=`) it would miss every exec on the
//! host's own mounts. Filesystems mounted later (USB drives, new tmpfs) are
//! picked up by re-reading the mount table every [`imp::REMARK_EVERY`].
//! Kernels before 4.20 lack filesystem marks; we fall back to mount marks.
//! We scan the file through the event's descriptor and deny only when a
//! **Critical** rule matches; everything else, including every failure,
//! timeout or oversize file, is allowed.
//!
//! # Risks (why this is off by default)
//!
//! - While a decision is pending the executing process is frozen. A slow
//!   scan delays every program start on the machine; a hung agent thread
//!   would freeze them until the agent exits (the kernel then allows all
//!   pending events). Decisions are bounded by `block_exec_budget_ms` and a
//!   per-file size cap, and verdicts are cached per (device, inode, ctime,
//!   size), but YARA-X's own timeout has one-second granularity. The cache
//!   key uses the inode change time, which every write updates and which,
//!   unlike mtime, the file's owner cannot set back.
//! - A false positive on a Critical rule stops a legitimate program from
//!   running until the rule is fixed or the feature turned off.
//! - Only executions (execve, and mmap via `FAN_OPEN_EXEC_PERM`) are
//!   covered; scripts run as `bash script.sh` are opened for reading, not
//!   execution, and are left to the post-write file watch.
//! - Needs root and a kernel >= 5.0.
//!
//! The decision logic is pure ([`decide`], [`VerdictCache`]) and unit
//! tested; the syscall glue is only exercised as root.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::time::Duration;

use khandaq_core::{CheckContext, CheckError, Domain, EventSink, Monitor, MonitorMeta, Severity, StopToken, Targets};

use crate::engine::FileReport;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    Deny,
}

/// What we know when the decision is due.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Inspection<'a> {
    /// The file was scanned.
    Scanned(&'a FileReport),
    /// It could not be read, was too large, or the engine was unavailable.
    Unavailable,
}

/// Deny only a completed, in-budget scan with a Critical detection.
pub fn decide(inspection: Inspection<'_>, elapsed: Duration, budget: Duration) -> Verdict {
    match inspection {
        _ if elapsed > budget => Verdict::Allow,
        Inspection::Scanned(r)
            if !r.timed_out
                && r.detections
                    .iter()
                    .any(|d| d.severity() == Severity::Critical && d.info.confidence == crate::rules::Confidence::Malicious) =>
        {
            Verdict::Deny
        }
        _ => Verdict::Allow,
    }
}

/// Identity of a file version: (device, inode, ctime seconds, ctime nanos, size).
pub type FileKey = (u64, u64, i64, i64, u64);

/// One mount point per filesystem (by device id) not marked yet, in order.
pub fn unmarked_filesystems(mounts: &[(PathBuf, u64)], marked: &HashSet<u64>) -> Vec<(PathBuf, u64)> {
    let mut seen = marked.clone();
    mounts.iter().filter(|(_, dev)| seen.insert(*dev)).cloned().collect()
}

/// Remembers recent verdicts so `ls` is not rescanned on every run.
#[derive(Debug, Default)]
pub struct VerdictCache {
    map: HashMap<FileKey, Verdict>,
    limit: usize,
}

impl VerdictCache {
    pub fn new(limit: usize) -> Self {
        Self { map: HashMap::new(), limit }
    }

    pub fn get(&self, key: &FileKey) -> Option<Verdict> {
        self.map.get(key).copied()
    }

    pub fn put(&mut self, key: FileKey, verdict: Verdict) {
        if self.map.len() >= self.limit {
            self.map.clear();
        }
        self.map.insert(key, verdict);
    }
}

/// How often a disabled guard re-reads `av.json` for `block_exec`.
const CONFIG_POLL: Duration = Duration::from_secs(60);

pub struct ExecGuard {
    meta: MonitorMeta,
}

impl ExecGuard {
    pub fn new() -> Self {
        Self {
            meta: MonitorMeta {
                id: "av.realtime.exec",
                title: "Block malware before it runs (Linux)",
                domain: Domain::Software,
                targets: Targets::LINUX,
                description: "Uses fanotify to stop programs that match Critical rules from starting. Off by default; enable with block_exec in av.json.",
                requires_admin: true,
            },
        }
    }
}

impl Default for ExecGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl Monitor for ExecGuard {
    fn meta(&self) -> &MonitorMeta {
        &self.meta
    }

    fn run(&self, ctx: &CheckContext, sink: &dyn EventSink, stop: &StopToken) -> Result<(), CheckError> {
        // Off by default. Wait for the setting rather than return: the
        // supervisor counts a return as a failure and restarts the monitor
        // with a warning, forever, on every machine that leaves it off.
        let mut announced = false;
        let cfg = loop {
            let cfg = crate::config::AvConfig::load();
            if cfg.block_exec {
                break cfg;
            }
            if !announced {
                tracing::info!("block-before-run is off (set \"block_exec\": true in av.json to enable)");
                announced = true;
            }
            if stop.wait(CONFIG_POLL) {
                return Ok(());
            }
        };
        if !ctx.platform.is_linux() || !ctx.is_elevated {
            return Err(CheckError::Other("block-before-run needs Linux and root".into()));
        }
        imp::run(&self.meta, &cfg, sink, stop)
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use std::collections::HashSet;
    use std::ffi::CString;
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::fs::MetadataExt;
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    use khandaq_core::{CheckError, EventSink, MonitorMeta, Severity, Status, StopToken};

    use super::{FileKey, Inspection, Verdict, VerdictCache, decide, unmarked_filesystems};
    use crate::config::AvConfig;
    use crate::engine::{self, ScanOptions};

    /// Largest file inspected before a decision; bigger files are allowed.
    const MAX_EXEC_SCAN: u64 = 16 * 1024 * 1024;
    /// How often the mount table is re-read for newly mounted filesystems.
    pub const REMARK_EVERY: Duration = Duration::from_secs(10);

    /// Filesystems marked so far, and whether this kernel supports
    /// `FAN_MARK_FILESYSTEM` (else mount marks, keyed by the same device id).
    struct Marks {
        devices: HashSet<u64>,
        per_filesystem: bool,
    }

    impl Marks {
        /// Marks every local filesystem not marked yet; returns how many were added.
        fn add_new(&mut self, group: &OwnedFd) -> usize {
            let mounts: Vec<(PathBuf, u64)> =
                local_mounts().into_iter().filter_map(|m| std::fs::metadata(&m).ok().map(|meta| (m, meta.dev()))).collect();
            let mut added = 0;
            for (mount, dev) in unmarked_filesystems(&mounts, &self.devices) {
                let Ok(c) = CString::new(mount.as_os_str().as_encoded_bytes()) else { continue };
                match self.mark(group, &c) {
                    Ok(()) => {
                        self.devices.insert(dev);
                        added += 1;
                    }
                    Err(e) => tracing::debug!("fanotify_mark {}: {e}", mount.display()),
                }
            }
            added
        }

        fn mark(&mut self, group: &OwnedFd, path: &CString) -> io::Result<()> {
            let try_mark = |how: libc::c_uint| {
                // SAFETY: valid fd and NUL-terminated path.
                let rc = unsafe {
                    libc::fanotify_mark(
                        group.as_raw_fd(),
                        libc::FAN_MARK_ADD | how,
                        libc::FAN_OPEN_EXEC_PERM,
                        libc::AT_FDCWD,
                        path.as_ptr(),
                    )
                };
                if rc == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
            };
            if self.per_filesystem {
                match try_mark(libc::FAN_MARK_FILESYSTEM) {
                    Err(e) if e.raw_os_error() == Some(libc::EINVAL) => {
                        tracing::warn!(
                            "this kernel has no fanotify filesystem marks (needs 4.20+); using mount marks, which can miss execs in other mount namespaces"
                        );
                        self.per_filesystem = false;
                    }
                    other => return other,
                }
            }
            try_mark(libc::FAN_MARK_MOUNT)
        }
    }

    pub fn run(meta: &MonitorMeta, cfg: &AvConfig, sink: &dyn EventSink, stop: &StopToken) -> Result<(), CheckError> {
        let engine = engine::shared()?;
        let budget = cfg.block_exec_budget();
        let opts =
            ScanOptions { max_size: MAX_EXEC_SCAN, timeout: budget.max(std::time::Duration::from_secs(1)), ..ScanOptions::default() };

        // SAFETY: plain syscall; the returned fd is owned below.
        let raw = unsafe {
            libc::fanotify_init(
                libc::FAN_CLASS_CONTENT | libc::FAN_CLOEXEC | libc::FAN_NONBLOCK,
                (libc::O_RDONLY | libc::O_LARGEFILE | libc::O_CLOEXEC) as libc::c_uint,
            )
        };
        if raw < 0 {
            return Err(CheckError::Other(format!("fanotify_init: {}", io::Error::last_os_error())));
        }
        // SAFETY: raw is a fresh, valid descriptor we own.
        let group = unsafe { OwnedFd::from_raw_fd(raw) };

        let mut marks = Marks { devices: HashSet::new(), per_filesystem: true };
        let marked = marks.add_new(&group);
        if marked == 0 {
            return Err(CheckError::Other(format!("fanotify_mark: {}", io::Error::last_os_error())));
        }
        let kind = if marks.per_filesystem { "filesystems" } else { "mounts" };
        tracing::info!("block-before-run: watching executions on {marked} {kind}");
        let mut remarked = Instant::now();

        let own_pid = std::process::id() as i32;
        let mut cache = VerdictCache::new(8192);
        let mut scanner = engine.scanner(opts);
        let mut buf = vec![0u8; 16 * 1024];
        let meta_len = std::mem::size_of::<libc::fanotify_event_metadata>();

        while !stop.is_stopped() {
            if remarked.elapsed() >= REMARK_EVERY {
                remarked = Instant::now();
                let added = marks.add_new(&group);
                if added > 0 {
                    tracing::info!("block-before-run: now also watching {added} newly mounted {kind}");
                }
            }
            let mut pfd = libc::pollfd { fd: group.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            // SAFETY: one valid pollfd.
            let n = unsafe { libc::poll(&mut pfd, 1, 200) };
            if n <= 0 {
                continue;
            }
            // SAFETY: buffer is valid for buf.len() bytes.
            let len = unsafe { libc::read(group.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            if len <= 0 {
                continue;
            }
            let mut off = 0usize;
            while off + meta_len <= len as usize {
                // SAFETY: the kernel wrote whole metadata records; read_unaligned copes with alignment.
                let ev: libc::fanotify_event_metadata = unsafe { std::ptr::read_unaligned(buf.as_ptr().add(off).cast()) };
                if ev.event_len as usize == 0 || ev.vers != libc::FANOTIFY_METADATA_VERSION {
                    break;
                }
                off += ev.event_len as usize;
                if ev.fd < 0 {
                    continue; // queue overflow notice
                }
                // SAFETY: the kernel handed us this descriptor; we close it.
                let file = unsafe { OwnedFd::from_raw_fd(ev.fd) };
                if ev.mask & libc::FAN_OPEN_EXEC_PERM == 0 {
                    continue;
                }
                let started = Instant::now();
                let verdict = if ev.pid == own_pid {
                    Verdict::Allow
                } else {
                    // Any panic here would leave the process frozen: catch it and allow.
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        inspect(&file, &mut scanner, &mut cache, started, budget, meta, sink)
                    }))
                    .unwrap_or(Verdict::Allow)
                };
                respond(&group, &file, verdict);
            }
        }
        Ok(())
    }

    fn inspect(
        file: &OwnedFd,
        scanner: &mut engine::FileScanner<'_>,
        cache: &mut VerdictCache,
        started: Instant,
        budget: std::time::Duration,
        meta: &MonitorMeta,
        sink: &dyn EventSink,
    ) -> Verdict {
        let Some((key, size)) = file_key(file) else { return Verdict::Allow };
        if let Some(v) = cache.get(&key) {
            return v;
        }
        let path = std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())).unwrap_or_else(|_| PathBuf::from("?"));
        let report = if size <= MAX_EXEC_SCAN { read_fd(file, size).map(|data| scanner.scan_bytes(&path, &data)) } else { None };
        let inspection = report.as_ref().map_or(Inspection::Unavailable, Inspection::Scanned);
        let verdict = decide(inspection, started.elapsed(), budget);
        if verdict == Verdict::Deny
            && let Some(r) = &report
            && let Some(d) = r.detections.iter().find(|d| d.severity() == Severity::Critical)
        {
            let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            let mut f = d.finding(meta.id, &path, &r.sha256);
            f.status = Status::Fail;
            f.summary = format!("Blocked {name} from running: matched {}", d.info.rule);
            sink.emit(f.evidence("blocked", "true"));
        }
        // Only cache completed decisions, so a slow first scan is retried.
        if report.as_ref().is_some_and(|r| !r.timed_out) {
            cache.put(key, verdict);
        }
        verdict
    }

    fn file_key(file: &OwnedFd) -> Option<(FileKey, u64)> {
        // SAFETY: zeroed stat is a valid out-parameter.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: valid fd and out-pointer.
        if unsafe { libc::fstat(file.as_raw_fd(), &mut st) } != 0 {
            return None;
        }
        Some((key_of(&st), st.st_size as u64))
    }

    /// The cache key: ctime, not mtime, which the owner can set back with
    /// `utimensat` after swapping the content (review 1.8).
    pub(super) fn key_of(st: &libc::stat) -> FileKey {
        (st.st_dev, st.st_ino, st.st_ctime, st.st_ctime_nsec, st.st_size as u64)
    }

    /// Reads the file through the event descriptor (opened by the kernel with
    /// FMODE_NONOTIFY, so this read does not raise events of its own).
    fn read_fd(file: &OwnedFd, size: u64) -> Option<Vec<u8>> {
        let mut data = vec![0u8; size as usize];
        let mut done = 0usize;
        while done < data.len() {
            // SAFETY: writes stay within data.
            let n = unsafe { libc::pread(file.as_raw_fd(), data[done..].as_mut_ptr().cast(), data.len() - done, done as libc::off_t) };
            if n < 0 {
                return None;
            }
            if n == 0 {
                break;
            }
            done += n as usize;
        }
        data.truncate(done);
        Some(data)
    }

    fn respond(group: &OwnedFd, file: &OwnedFd, verdict: Verdict) {
        let response = libc::fanotify_response {
            fd: file.as_raw_fd(),
            response: match verdict {
                Verdict::Allow => libc::FAN_ALLOW,
                Verdict::Deny => libc::FAN_DENY,
            },
        };
        // SAFETY: writes one fanotify_response struct.
        let n = unsafe {
            libc::write(
                group.as_raw_fd(),
                (&response as *const libc::fanotify_response).cast(),
                std::mem::size_of::<libc::fanotify_response>(),
            )
        };
        if n < 0 {
            tracing::warn!("fanotify response: {}", io::Error::last_os_error());
        }
    }

    /// Mount points of local filesystems (not proc, sysfs, network shares, ...).
    fn local_mounts() -> Vec<PathBuf> {
        let text = std::fs::read_to_string("/proc/self/mounts").unwrap_or_default();
        let excluded = crate::locations::excluded_mounts(&text);
        let mut v: Vec<PathBuf> = text
            .lines()
            .filter_map(|l| l.split_whitespace().nth(1).map(|m| PathBuf::from(m.replace("\\040", " "))))
            .filter(|m| !excluded.contains(m) && !excluded.iter().any(|x| m.starts_with(x)))
            .collect();
        v.sort();
        v.dedup();
        if v.is_empty() {
            v.push(Path::new("/").to_path_buf());
        }
        v
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use khandaq_core::{CheckError, EventSink, MonitorMeta, StopToken};

    use crate::config::AvConfig;

    pub fn run(_meta: &MonitorMeta, _cfg: &AvConfig, _sink: &dyn EventSink, _stop: &StopToken) -> Result<(), CheckError> {
        Err(CheckError::Other("block-before-run is only available on Linux".into()))
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::engine::Detection;
    use crate::rules::RuleInfo;

    struct NoSink;
    impl EventSink for NoSink {
        fn emit(&self, _: khandaq_core::Finding) {}
    }

    /// Off (the default), the guard waits for the setting instead of
    /// returning, which the agent's supervisor would count as a failure and
    /// restart with a warning forever; it still ends promptly when stopped.
    #[test]
    fn a_disabled_guard_idles_until_stopped() {
        if crate::config::AvConfig::load().block_exec {
            return; // this machine turned it on; nothing to show here
        }
        let stop = StopToken::new();
        let s = stop.clone();
        let running = std::thread::spawn(move || ExecGuard::new().run(&CheckContext::detect(), &NoSink, &s));
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(!running.is_finished(), "the disabled guard returned before it was stopped");
        stop.stop();
        let started = std::time::Instant::now();
        running.join().unwrap().unwrap();
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    fn report(severities: &[Severity], timed_out: bool) -> FileReport {
        FileReport {
            path: PathBuf::from("/tmp/x"),
            size: 1,
            sha256: String::new(),
            detections: severities
                .iter()
                .map(|s| Detection {
                    engine: "yara-x".into(),
                    info: RuleInfo {
                        rule: "R".into(),
                        namespace: "khandaq".into(),
                        severity: *s,
                        confidence: crate::rules::Confidence::Malicious,
                        author: "a".into(),
                        source: "s".into(),
                        source_url: None,
                        license: "MIT".into(),
                        description: None,
                    },
                    member: None,
                })
                .collect(),
            timed_out,
            ..FileReport::clean(std::path::Path::new("/tmp/x"), 1, String::new())
        }
    }

    const B: Duration = Duration::from_millis(250);
    const FAST: Duration = Duration::from_millis(5);

    #[test]
    fn denies_only_critical_within_budget() {
        assert_eq!(decide(Inspection::Scanned(&report(&[Severity::Critical], false)), FAST, B), Verdict::Deny);
        assert_eq!(decide(Inspection::Scanned(&report(&[Severity::High, Severity::Critical], false)), FAST, B), Verdict::Deny);
        assert_eq!(decide(Inspection::Scanned(&report(&[Severity::High], false)), FAST, B), Verdict::Allow);
        assert_eq!(decide(Inspection::Scanned(&report(&[], false)), FAST, B), Verdict::Allow);
    }

    #[test]
    fn fails_open() {
        let crit = report(&[Severity::Critical], false);
        assert_eq!(decide(Inspection::Scanned(&crit), Duration::from_secs(1), B), Verdict::Allow, "over budget");
        assert_eq!(decide(Inspection::Scanned(&report(&[Severity::Critical], true)), FAST, B), Verdict::Allow, "timed out");
        assert_eq!(decide(Inspection::Unavailable, FAST, B), Verdict::Allow);
    }

    #[test]
    fn each_filesystem_is_marked_once() {
        let mounts = [("/", 1), ("/home", 2), ("/srv/bind", 1), ("/media/usb", 3)].map(|(p, d)| (PathBuf::from(p), d));
        let first = unmarked_filesystems(&mounts, &HashSet::new());
        assert_eq!(first.iter().map(|(_, d)| *d).collect::<Vec<_>>(), [1, 2, 3], "a bind mount of / is not marked twice");
        assert_eq!(first[0].0, PathBuf::from("/"));
        let marked: HashSet<u64> = [1, 2].into();
        assert_eq!(unmarked_filesystems(&mounts, &marked), [(PathBuf::from("/media/usb"), 3)], "only the new USB drive");
    }

    /// Review 1.8: overwriting a cached file with same-size content and
    /// setting its mtime back must not reuse the cached verdict.
    #[cfg(target_os = "linux")]
    #[test]
    fn restoring_mtime_does_not_reuse_a_verdict() {
        use std::os::fd::AsRawFd;

        let path = std::env::temp_dir().join(format!("khandaq-fan-key-{}", std::process::id()));
        std::fs::write(&path, b"benign!").unwrap();
        let stat = |p: &std::path::Path| {
            let f = std::fs::File::open(p).unwrap();
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            assert_eq!(unsafe { libc::fstat(f.as_raw_fd(), &mut st) }, 0);
            st
        };
        let before = stat(&path);
        let mtime = std::fs::metadata(&path).unwrap().modified().unwrap();
        std::thread::sleep(Duration::from_millis(30));
        std::fs::write(&path, b"payload").unwrap();
        std::fs::File::options().write(true).open(&path).unwrap().set_modified(mtime).unwrap();
        let after = stat(&path);
        assert_eq!((after.st_mtime, after.st_mtime_nsec), (before.st_mtime, before.st_mtime_nsec), "mtime was restored");
        assert_ne!(imp::key_of(&before), imp::key_of(&after), "the swapped file must get a new key");
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn cache_is_bounded() {
        let mut c = VerdictCache::new(2);
        c.put((1, 1, 0, 0, 1), Verdict::Allow);
        c.put((1, 2, 0, 0, 1), Verdict::Deny);
        assert_eq!(c.get(&(1, 2, 0, 0, 1)), Some(Verdict::Deny));
        c.put((1, 3, 0, 0, 1), Verdict::Allow);
        assert_eq!(c.get(&(1, 1, 0, 0, 1)), None);
        assert_eq!(c.get(&(1, 3, 0, 0, 1)), Some(Verdict::Allow));
    }
}
