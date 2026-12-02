//! `av.realtime.files`: scans new and changed files right after they are written.
//!
//! Uses the `notify` crate (ReadDirectoryChangesW on Windows, inotify on
//! Linux). This is post-write scanning: the filesystem is never blocked. The
//! watcher callback only queues paths; a [`Debouncer`] waits until a file has
//! been quiet for a moment (downloads and installers write in bursts) and the
//! monitor thread then scans it and emits one event per detection. Blocking a
//! file before it runs is Defender's job on Windows and `av.realtime.exec`'s
//! on Linux.
//!
//! Watched: the quick-scan folders (every file), and with `watch_wide` the
//! busy folders of [`crate::locations::wide_folders`] (AppData\Roaming,
//! ProgramData, Public) for risky file types only, plus removable drives.
//! Files carrying the Mark of the Web are scanned first. A removable drive
//! that appears (polled every few seconds) is scanned on a worker thread,
//! bounded by [`USB_MAX_FILES`] and [`USB_BUDGET`]; its detections count as
//! found by `av.realtime.removable`. Detections get Defender's second
//! opinion, are recorded, and wake the automatic response.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use khandaq_core::{CheckContext, CheckError, Domain, EventSink, Monitor, MonitorMeta, StopToken, Targets};
use notify::{EventKind, RecursiveMode, Watcher};

use crate::config::{self, AvConfig};
use crate::engine::{self, FileOutcome, ScanOptions};
use crate::locations;
use crate::scan::{self, DetectionRecord, is_within};

/// Holds paths until they have stopped changing.
#[derive(Debug)]
pub struct Debouncer {
    quiet: Duration,
    max_wait: Duration,
    limit: usize,
    /// path -> (first seen, last seen)
    pending: HashMap<PathBuf, (Instant, Instant)>,
}

impl Debouncer {
    /// `quiet`: how long a file must be unchanged; `max_wait`: scan anyway
    /// after this long even if it keeps changing; `limit`: most paths held.
    pub fn new(quiet: Duration, max_wait: Duration, limit: usize) -> Self {
        Self { quiet, max_wait, limit, pending: HashMap::new() }
    }

    /// Records a change. Returns false when the queue is full and the path was dropped.
    pub fn touch(&mut self, path: PathBuf, now: Instant) -> bool {
        if let Some(entry) = self.pending.get_mut(&path) {
            entry.1 = now;
            return true;
        }
        if self.pending.len() >= self.limit {
            return false;
        }
        self.pending.insert(path, (now, now));
        true
    }

    /// Paths ready to scan, removed from the queue, oldest first.
    pub fn due(&mut self, now: Instant) -> Vec<PathBuf> {
        let mut ready: Vec<(Instant, PathBuf)> = self
            .pending
            .iter()
            .filter(|(_, (first, last))| now.duration_since(*last) >= self.quiet || now.duration_since(*first) >= self.max_wait)
            .map(|(p, (first, _))| (*first, p.clone()))
            .collect();
        ready.sort();
        for (_, p) in &ready {
            self.pending.remove(p);
        }
        ready.into_iter().map(|(_, p)| p).collect()
    }

    pub fn len(&self) -> usize {
        self.pending.len()
    }

    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }
}

/// Whether a filesystem event means a file may have new content.
fn is_write(kind: &EventKind) -> bool {
    use notify::event::{ModifyKind, RenameMode};
    match kind {
        EventKind::Create(_) => true,
        EventKind::Modify(ModifyKind::Name(mode)) => matches!(mode, RenameMode::To | RenameMode::Both | RenameMode::Any),
        EventKind::Modify(ModifyKind::Metadata(_)) => false,
        EventKind::Modify(_) => true,
        // inotify's IN_CLOSE_WRITE: the best moment to scan.
        EventKind::Access(notify::event::AccessKind::Close(notify::event::AccessMode::Write)) => true,
        _ => false,
    }
}

pub struct FileWatch {
    meta: MonitorMeta,
}

impl FileWatch {
    pub fn new() -> Self {
        Self {
            meta: MonitorMeta {
                id: "av.realtime.files",
                title: "Real-time file scanning",
                domain: Domain::Software,
                targets: Targets::EVERYWHERE,
                description: "Scans new and changed files in Downloads, Desktop, Temp, start-up folders, AppData, ProgramData and removable drives right after they are written, and scans a USB drive when it is connected.",
                requires_admin: false,
            },
        }
    }
}

impl Default for FileWatch {
    fn default() -> Self {
        Self::new()
    }
}

impl Monitor for FileWatch {
    fn meta(&self) -> &MonitorMeta {
        &self.meta
    }

    fn run(&self, _ctx: &CheckContext, sink: &dyn EventSink, stop: &StopToken) -> Result<(), CheckError> {
        let mut cfg = AvConfig::load();
        let mut folders = locations::watch_folders_now();
        folders.extend(cfg.extra_watch_folders.iter().filter(|p| p.exists()).cloned());
        let wide = if cfg.watch_wide { locations::wide_folders() } else { Vec::new() };
        let own = config::own_dirs();

        let (tx, rx) = mpsc::channel();
        let mut watcher = notify::recommended_watcher(move |res: notify::Result<notify::Event>| {
            if let Ok(ev) = res
                && is_write(&ev.kind)
            {
                for p in ev.paths {
                    let _ = tx.send(p);
                }
            }
        })
        .map_err(|e| CheckError::Other(format!("file watch: {e}")))?;
        let mut watching = 0;
        for f in folders.iter().chain(&wide) {
            match watcher.watch(f, RecursiveMode::Recursive) {
                Ok(()) => watching += 1,
                Err(e) => tracing::warn!("file watch: cannot watch {}: {e}", f.display()),
            }
        }
        if watching == 0 {
            return Err(CheckError::Other("file watch: none of the folders could be watched".into()));
        }
        tracing::info!("file watch: watching {watching} folders");

        let mut debounce = Debouncer::new(Duration::from_secs(2), Duration::from_secs(30), QUEUE_LIMIT);
        let mut pacer = Pacer::new(cfg.realtime_max_mb_per_sec, cfg.realtime_max_files_per_sec, Instant::now());
        let mut rescans = Rescans::new(Duration::from_secs(cfg.realtime_rescan_cooldown_secs));
        // Scanned first: files carrying the Mark of the Web.
        let mut urgent: VecDeque<PathBuf> = VecDeque::new();
        let mut normal: VecDeque<PathBuf> = VecDeque::new();
        let mut opts = ScanOptions::from(&cfg);
        let mut drives: HashSet<PathBuf> = locations::removable_roots().into_iter().collect();
        for d in &drives {
            let _ = watcher.watch(d, RecursiveMode::Recursive);
        }
        let (usb_tx, usb_rx) = mpsc::channel::<UsbResult>();
        let mut last_poll = Instant::now();
        let mut last_reload = Instant::now();
        let mut last_save = Instant::now();
        let mut last_refresh = Instant::now();
        while !stop.is_stopped() {
            // Without work waiting this is the idle sleep; with it, only a look at the queue.
            let wait = if (urgent.is_empty() && normal.is_empty()) || !pacer.ready(Instant::now()) {
                Duration::from_millis(250)
            } else {
                Duration::from_millis(1)
            };
            match rx.recv_timeout(wait) {
                Ok(p) => {
                    // Only wide folders and removable drives filter by file type.
                    let filtered =
                        |p: &Path| wide.iter().chain(drives.iter()).any(|w| is_within(p, w)) && !folders.iter().any(|f| is_within(p, f));
                    let take = |p: PathBuf, debounce: &mut Debouncer| {
                        if own.iter().any(|d| is_within(&p, d)) || (filtered(&p) && !worth_scanning(&p)) {
                            return true;
                        }
                        debounce.touch(p, Instant::now())
                    };
                    if !take(p, &mut debounce) {
                        tracing::warn!("file watch: too many pending files, dropping events");
                    }
                    // Drain whatever else arrived without waiting.
                    while let Ok(p) = rx.try_recv() {
                        take(p, &mut debounce);
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
            // Removable drives: watch and scan new ones.
            if cfg.scan_removable && last_poll.elapsed() >= USB_POLL {
                last_poll = Instant::now();
                let now: HashSet<PathBuf> = locations::removable_roots().into_iter().collect();
                for d in now.difference(&drives) {
                    tracing::info!("file watch: removable drive {} connected; scanning it", d.display());
                    if cfg.watch_wide {
                        let _ = watcher.watch(d, RecursiveMode::Recursive);
                    }
                    spawn_usb_scan(d.clone(), opts.clone(), usb_tx.clone());
                }
                for d in drives.difference(&now) {
                    let _ = watcher.unwatch(d);
                }
                drives = now;
            }
            while let Ok(r) = usb_rx.try_recv() {
                handle(sink, &cfg, r.report, "av.realtime.removable");
            }
            if last_reload.elapsed() >= RELOAD {
                last_reload = Instant::now();
                cfg = AvConfig::load();
                opts = ScanOptions::from(&cfg);
                pacer.set_limits(cfg.realtime_max_mb_per_sec, cfg.realtime_max_files_per_sec);
                rescans.set_window(Duration::from_secs(cfg.realtime_rescan_cooldown_secs));
            }
            // A person who signs in for the first time, or a folder created or redirected later.
            if last_refresh.elapsed() >= WATCH_REFRESH {
                last_refresh = Instant::now();
                let mut now = locations::watch_folders_now();
                now.extend(cfg.extra_watch_folders.iter().filter(|p| p.exists()).cloned());
                for f in now {
                    if !folders.contains(&f) {
                        match watcher.watch(&f, RecursiveMode::Recursive) {
                            Ok(()) => {
                                tracing::info!("file watch: now also watching {}", f.display());
                                folders.push(f);
                            }
                            Err(e) => tracing::debug!("file watch: cannot watch {}: {e}", f.display()),
                        }
                    }
                }
            }
            if last_save.elapsed() >= SAVE_CACHE {
                last_save = Instant::now();
                crate::cache::persist();
            }
            let now = Instant::now();
            let released = rescans.release(now);
            for path in released.into_iter().chain(debounce.due(now)) {
                if !rescans.admit(&path, now, is_program_or_script) {
                    continue;
                }
                if urgent.len() + normal.len() >= QUEUE_LIMIT {
                    tracing::warn!("file watch: too many files waiting, dropping {}", path.display());
                } else if crate::motw::from_internet(&path) {
                    urgent.push_back(path);
                } else {
                    normal.push_back(path);
                }
            }
            if (urgent.is_empty() && normal.is_empty()) || !pacer.ready(Instant::now()) {
                continue;
            }
            // Re-fetched each batch so a rules update takes effect.
            let engine = engine::shared()?;
            let mut scanner = engine.scanner(opts.clone());
            let batch = Instant::now();
            while !stop.is_stopped() && batch.elapsed() < BATCH && pacer.ready(Instant::now()) {
                let Some(path) = urgent.pop_front().or_else(|| normal.pop_front()) else { break };
                if !path.is_file() {
                    continue;
                }
                if let FileOutcome::Scanned(r) = scanner.scan_path(&path) {
                    // A verdict from the cache read nothing.
                    if !r.cached {
                        pacer.charge(r.size, Instant::now());
                        rescans.scanned(&path, Instant::now());
                    }
                    handle(sink, &cfg, r, self.meta.id);
                }
            }
        }
        crate::cache::persist();
        Ok(())
    }
}

/// Most files waiting at each stage, about what a 50k-file burst needs.
const QUEUE_LIMIT: usize = 50_000;
/// One turn of scanning, so events keep being taken while a burst is worked off.
const BATCH: Duration = Duration::from_millis(200);
/// How often the folders to watch are worked out again.
const WATCH_REFRESH: Duration = Duration::from_secs(5 * 60);
/// A program or script that keeps changing is scanned at least this often.
const PROGRAM_RESCAN: Duration = Duration::from_secs(30);

/// Limits how fast the file watch scans: a token bucket, one second deep,
/// for bytes and for files. A scan is paid for afterwards, so one file larger
/// than the bucket is still scanned and the next waits for the debt.
#[derive(Debug)]
pub struct Pacer {
    bytes_per_sec: f64,
    files_per_sec: f64,
    bytes: f64,
    files: f64,
    last: Instant,
}

impl Pacer {
    pub fn new(mb_per_sec: u32, files_per_sec: u32, now: Instant) -> Self {
        let mut p = Self { bytes_per_sec: 0.0, files_per_sec: 0.0, bytes: 0.0, files: 0.0, last: now };
        p.set_limits(mb_per_sec, files_per_sec);
        p.bytes = p.bytes_per_sec;
        p.files = p.files_per_sec;
        p
    }

    /// 0: no limit.
    pub fn set_limits(&mut self, mb_per_sec: u32, files_per_sec: u32) {
        self.bytes_per_sec = f64::from(mb_per_sec) * 1024.0 * 1024.0;
        self.files_per_sec = f64::from(files_per_sec);
        self.bytes = self.bytes.min(self.bytes_per_sec);
        self.files = self.files.min(self.files_per_sec);
    }

    fn refill(&mut self, now: Instant) {
        let secs = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = now;
        self.bytes = (self.bytes + secs * self.bytes_per_sec).min(self.bytes_per_sec);
        self.files = (self.files + secs * self.files_per_sec).min(self.files_per_sec);
    }

    /// Whether the next file may be scanned at `now`.
    pub fn ready(&mut self, now: Instant) -> bool {
        self.refill(now);
        self.bytes >= 0.0 && self.files >= 0.0
    }

    /// Pays for one scanned file of `size` bytes.
    pub fn charge(&mut self, size: u64, now: Instant) {
        self.refill(now);
        if self.bytes_per_sec > 0.0 {
            self.bytes -= size as f64;
        }
        if self.files_per_sec > 0.0 {
            self.files -= 1.0;
        }
    }
}

/// Spaces out scans of a file that keeps changing. A first change is never
/// delayed. A later one waits for the end of the window and then the file, as
/// it is by then, is scanned: delayed, not dropped.
#[derive(Debug)]
pub struct Rescans {
    window: Duration,
    recent: HashMap<PathBuf, Instant>,
    held: HashMap<PathBuf, Instant>,
}

impl Rescans {
    pub fn new(window: Duration) -> Self {
        Self { window, recent: HashMap::new(), held: HashMap::new() }
    }

    pub fn set_window(&mut self, window: Duration) {
        self.window = window;
    }

    /// Whether to scan `path` now; if not it is held and comes back from [`release`](Self::release).
    pub fn admit(&mut self, path: &Path, now: Instant, is_program: impl FnOnce(&Path) -> bool) -> bool {
        let Some(&last) = self.recent.get(path) else { return true };
        if self.window.is_zero() || self.held.len() >= QUEUE_LIMIT {
            return true;
        }
        let window = if is_program(path) { self.window.min(PROGRAM_RESCAN) } else { self.window };
        if now.saturating_duration_since(last) >= window {
            return true;
        }
        self.held.insert(path.to_path_buf(), last + window);
        false
    }

    /// Held paths whose time has come.
    pub fn release(&mut self, now: Instant) -> Vec<PathBuf> {
        let due: Vec<PathBuf> = self.held.iter().filter(|(_, at)| **at <= now).map(|(p, _)| p.clone()).collect();
        for p in &due {
            self.held.remove(p);
        }
        due
    }

    /// Records that `path`'s content was read and scanned.
    pub fn scanned(&mut self, path: &Path, now: Instant) {
        if self.recent.len() >= QUEUE_LIMIT {
            let window = self.window;
            self.recent.retain(|_, at| now.saturating_duration_since(*at) < window);
            if self.recent.len() >= QUEUE_LIMIT {
                self.recent.clear();
            }
        }
        self.recent.insert(path.to_path_buf(), now);
    }
}

/// How often removable drives are listed.
const USB_POLL: Duration = Duration::from_secs(5);
/// Settings are read again this often.
const RELOAD: Duration = Duration::from_secs(60);
/// The verdict cache is saved this often.
const SAVE_CACHE: Duration = Duration::from_secs(600);
/// A connected drive is scanned up to this many files ...
pub const USB_MAX_FILES: u64 = 20_000;
/// ... or this long, whichever comes first.
pub const USB_BUDGET: Duration = Duration::from_secs(10 * 60);

/// Risky by name, or a program by its first bytes.
fn is_program_or_script(p: &Path) -> bool {
    let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    if crate::unpack::is_risky_name(&name) || name.eq_ignore_ascii_case("autorun.inf") {
        return true;
    }
    let head = crate::cache::head(p, 4);
    head.starts_with(b"MZ") || head.starts_with(b"\x7FELF")
}

/// What the busy folders are worth reading: programs, scripts, and the
/// documents and archives that carry them.
fn worth_scanning(p: &Path) -> bool {
    if is_program_or_script(p) {
        return true;
    }
    let ext = p.extension().map(|e| e.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
    matches!(ext.as_str(), "zip" | "7z" | "rar" | "cab" | "doc" | "xls" | "ppt" | "docx" | "xlsx" | "rtf" | "pdf" | "tmp")
}

struct UsbResult {
    report: engine::FileReport,
}

/// Scans a newly connected drive on its own thread; detections go back to the monitor.
fn spawn_usb_scan(root: PathBuf, mut opts: ScanOptions, tx: mpsc::Sender<UsbResult>) {
    opts.background = true;
    let _ = std::thread::Builder::new().name("usb scan".into()).spawn(move || {
        crate::schedule::background_thread();
        let Ok(engine) = engine::shared() else { return };
        let started = khandaq_time::UtcTimestamp::now();
        let deadline = Instant::now() + USB_BUDGET;
        let targets = [scan::Target { path: root.clone(), label: "removable drive".into() }];
        let n = std::cell::Cell::new(0u64);
        let mut summary = scan::run(
            &engine,
            opts,
            &targets,
            &config::own_dirs(),
            &|| Instant::now() > deadline || n.get() >= USB_MAX_FILES,
            &mut |o, done| {
                n.set(done);
                if let FileOutcome::Scanned(r) = o
                    && !r.detections.is_empty()
                {
                    let _ = tx.send(UsbResult { report: r.clone() });
                }
            },
        );
        summary.infected.clear();
        scan::record_history(scan::history_entry("removable", "usb", started, &summary));
        crate::cache::persist();
        tracing::info!("usb scan of {}: {} files", root.display(), summary.scanned);
    });
}

/// Second opinion, events, record, and a nudge to the automatic response.
fn handle(sink: &dyn EventSink, cfg: &AvConfig, mut r: engine::FileReport, found_by: &str) {
    if r.detections.is_empty() {
        return;
    }
    let notes = crate::confirm::apply(&mut r, cfg);
    let mut records = Vec::new();
    for d in &r.detections {
        let rec = DetectionRecord::new(&r, d, found_by, &notes);
        sink.emit(rec.finding(found_by));
        records.push(rec);
    }
    if let Err(e) = scan::record_detections(records) {
        tracing::warn!("file watch: cannot record detection for {}: {e}", r.path.display());
    }
    crate::respond::wake_response();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debounce_waits_for_quiet_and_caps_wait() {
        let mut d = Debouncer::new(Duration::from_secs(2), Duration::from_secs(10), 100);
        let t0 = Instant::now();
        d.touch("a".into(), t0);
        d.touch("b".into(), t0 + Duration::from_millis(500));
        assert!(d.due(t0 + Duration::from_secs(1)).is_empty());
        // a quiet for 2 s; b touched again so not yet.
        d.touch("b".into(), t0 + Duration::from_millis(1900));
        assert_eq!(d.due(t0 + Duration::from_secs(2)), [PathBuf::from("a")]);
        assert!(d.due(t0 + Duration::from_secs(3)).is_empty());
        assert_eq!(d.due(t0 + Duration::from_millis(3900)), [PathBuf::from("b")]);
        assert!(d.is_empty());

        // A file that never stops changing is still scanned after max_wait.
        d.touch("busy".into(), t0);
        for s in 1..=10 {
            d.touch("busy".into(), t0 + Duration::from_secs(s));
        }
        assert_eq!(d.due(t0 + Duration::from_secs(10)), [PathBuf::from("busy")]);
    }

    #[test]
    fn debounce_limit() {
        let mut d = Debouncer::new(Duration::from_secs(1), Duration::from_secs(5), 2);
        let t = Instant::now();
        assert!(d.touch("a".into(), t));
        assert!(d.touch("b".into(), t));
        assert!(d.touch("a".into(), t), "existing path always updates");
        assert!(!d.touch("c".into(), t));
        assert_eq!(d.len(), 2);
    }

    fn secs(t: Instant, s: f64) -> Instant {
        t + Duration::from_secs_f64(s)
    }

    #[test]
    fn pacer_caps_the_byte_rate_of_a_burst() {
        let t0 = Instant::now();
        let mut p = Pacer::new(32, 0, t0);
        // A burst of 1 MB files for ten simulated seconds, stepping 1 ms.
        let (mut now, mut mb) = (t0, 0u64);
        for _ in 0..10_000 {
            if p.ready(now) {
                p.charge(1024 * 1024, now);
                mb += 1;
            }
            now = secs(now, 0.001);
        }
        assert!((320..=353).contains(&mb), "{mb} MB in 10 s at 32 MB/s");
    }

    #[test]
    fn pacer_caps_files_and_lets_one_big_file_through() {
        let t0 = Instant::now();
        let mut p = Pacer::new(0, 100, t0);
        let mut n = 0;
        for i in 0..2000 {
            let now = secs(t0, f64::from(i) / 1000.0);
            if p.ready(now) {
                p.charge(0, now);
                n += 1;
            }
        }
        assert!((200..=301).contains(&n), "{n} files in 2 s at 100/s");

        let mut p = Pacer::new(32, 0, t0);
        assert!(p.ready(t0));
        p.charge(64 * 1024 * 1024, t0);
        assert!(!p.ready(secs(t0, 0.5)), "pays the debt");
        assert!(p.ready(secs(t0, 1.1)));
        let mut none = Pacer::new(0, 0, t0);
        none.charge(u64::MAX, t0);
        assert!(none.ready(t0), "0 means no limit");
    }

    #[test]
    fn a_changing_file_waits_but_is_not_lost() {
        let t0 = Instant::now();
        let p = Path::new("log.txt");
        let mut r = Rescans::new(Duration::from_secs(600));
        assert!(r.admit(p, t0, |_| false), "first change at once");
        r.scanned(p, t0);
        assert!(!r.admit(p, secs(t0, 5.0), |_| false));
        assert!(r.release(secs(t0, 599.0)).is_empty());
        assert_eq!(r.release(secs(t0, 600.0)), [p.to_path_buf()], "last version still scanned");
        assert!(r.release(secs(t0, 601.0)).is_empty());
        assert!(r.admit(p, secs(t0, 600.0), |_| false));
    }

    #[test]
    fn a_changing_program_is_scanned_again_soon() {
        let t0 = Instant::now();
        let p = Path::new("a.exe");
        let mut r = Rescans::new(Duration::from_secs(600));
        r.scanned(p, t0);
        assert!(!r.admit(p, secs(t0, 29.0), |_| true));
        assert_eq!(r.release(secs(t0, 30.0)), [p.to_path_buf()]);
        assert!(r.admit(p, secs(t0, 30.0), |_| true));
        let mut off = Rescans::new(Duration::ZERO);
        off.scanned(p, t0);
        assert!(off.admit(p, t0, |_| false), "0 turns it off");
    }

    #[test]
    fn write_events() {
        use notify::event::{AccessKind, AccessMode, CreateKind, DataChange, ModifyKind, RemoveKind, RenameMode};
        assert!(is_write(&EventKind::Create(CreateKind::File)));
        assert!(is_write(&EventKind::Modify(ModifyKind::Data(DataChange::Content))));
        assert!(is_write(&EventKind::Modify(ModifyKind::Name(RenameMode::To))));
        assert!(!is_write(&EventKind::Modify(ModifyKind::Name(RenameMode::From))));
        assert!(is_write(&EventKind::Access(AccessKind::Close(AccessMode::Write))));
        assert!(!is_write(&EventKind::Remove(RemoveKind::File)));
    }
}
