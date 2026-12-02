//! `tracing` setup: daily-rolling file in the log dir, plus stderr in console
//! mode (and under systemd, where stderr goes to the journal).
//! Filter with `KHANDAQ_LOG` (same syntax as `RUST_LOG`), default `info`.
//!
//! The log files are opened relative to the log folder's verified handle
//! ([`Dir`]), never by path, so a link planted at a log file's name (or at
//! the folder's) can never redirect a write made as SYSTEM or root.

use std::fs::File;
use std::io::{self, IsTerminal, Write};
use std::sync::Arc;

use khandaq_time::UtcTimestamp;
use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

use crate::dir::Dir;

/// Daily log files kept by default (`[retention] log_days`).
#[cfg(test)]
const KEEP: usize = 14;

/// `agent.YYYY-MM-DD.log` in the open log folder, switching to a new file
/// (and pruning to the newest `keep`) when the UTC date changes. A day's
/// file stops growing at `max_bytes` (`[retention] log_file_mb`): one line
/// says so, and the rest of that day's lines are dropped, so a log storm
/// cannot fill the disk.
pub struct DailyFile {
    dir: Arc<Dir>,
    day: String,
    file: Option<File>,
    keep: usize,
    max_bytes: u64,
    written: u64,
}

/// The line written when a day's file reaches its cap.
/// Log lines waiting for the writer thread; more are dropped (lossy).
const LOG_QUEUE_LINES: usize = 8192;

pub const CAPPED: &str = "log size limit for today reached; further lines are dropped until midnight UTC ([retention] log_file_mb)\n";

impl DailyFile {
    pub fn new(dir: Arc<Dir>, keep: usize, max_bytes: u64) -> Self {
        Self { dir, day: String::new(), file: None, keep: keep.max(1), max_bytes, written: 0 }
    }

    fn name(day: &str) -> String {
        format!("agent.{day}.log")
    }

    fn current(&mut self) -> io::Result<&mut File> {
        let today = UtcTimestamp::now().strftime("%Y-%m-%d").to_string();
        if self.file.is_none() || self.day != today {
            let file = self.dir.append(&Self::name(&today))?;
            self.written = file.metadata().map(|m| m.len()).unwrap_or(0);
            self.file = Some(file);
            self.day = today;
            self.prune();
        }
        Ok(self.file.as_mut().expect("opened above"))
    }

    fn prune(&self) {
        let Ok(names) = self.dir.list() else { return };
        let mut logs: Vec<String> =
            names.into_iter().filter_map(|n| n.into_string().ok()).filter(|n| n.starts_with("agent.") && n.ends_with(".log")).collect();
        logs.sort();
        let excess = logs.len().saturating_sub(self.keep);
        for old in &logs[..excess] {
            let _ = self.dir.remove_file(old);
        }
    }
}

impl Write for DailyFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.current()?;
        let file = self.file.as_mut().expect("opened by current");
        if self.written >= self.max_bytes {
            return Ok(buf.len());
        }
        if self.written + buf.len() as u64 > self.max_bytes {
            file.write_all(CAPPED.as_bytes())?;
            self.written = self.max_bytes;
            return Ok(buf.len());
        }
        file.write_all(buf)?;
        self.written += buf.len() as u64;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        match self.file.as_mut() {
            Some(f) => f.flush(),
            None => Ok(()),
        }
    }
}

/// Keep the returned guard alive for the life of the process; dropping it
/// flushes buffered log lines. `log_dir` is `None` when the data folder
/// could not be prepared; then only stderr is used.
pub fn init(log_dir: Option<Arc<Dir>>, console: bool, retention: &crate::config::RetentionConfig) -> Option<WorkerGuard> {
    let filter = || EnvFilter::try_from_env("KHANDAQ_LOG").unwrap_or_else(|_| EnvFilter::new("info"));
    // No colour codes when stderr is the journal or a file.
    let ansi = std::io::stderr().is_terminal();

    match log_dir {
        Some(dir) => {
            let daily = DailyFile::new(dir, retention.log_days as usize, retention.log_file_bytes());
            // The channel is allocated in full up front: the default 128,000
            // lines cost 4 MB for as long as the agent runs. 8,192 lines
            // (256 KB) is far more than the agent logs between two writes.
            let (writer, guard) =
                tracing_appender::non_blocking::NonBlockingBuilder::default().buffered_lines_limit(LOG_QUEUE_LINES).finish(daily);
            let file = tracing_subscriber::fmt::layer().with_writer(writer).with_ansi(false);
            tracing_subscriber::registry()
                .with(filter())
                .with(file)
                .with(console.then(|| tracing_subscriber::fmt::layer().with_writer(std::io::stderr).with_ansi(ansi)))
                .init();
            Some(guard)
        }
        None => {
            tracing_subscriber::registry()
                .with(filter())
                .with(console.then(|| tracing_subscriber::fmt::layer().with_writer(std::io::stderr).with_ansi(ansi)))
                .init();
            tracing::error!("file logging unavailable: the log folder was not prepared");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_through_the_folder_handle_and_keeps_fourteen_days() {
        let base = std::env::temp_dir().join(format!("khandaq-logging-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        for day in 1..=20 {
            std::fs::write(base.join(format!("agent.2020-01-{day:02}.log")), b"old").unwrap();
        }
        std::fs::write(base.join("other.txt"), b"keep").unwrap();
        let mut log = DailyFile::new(Arc::new(crate::dir::open(&base).unwrap()), KEEP, 1 << 20);
        log.write_all(b"line\n").unwrap();
        log.flush().unwrap();
        let today = DailyFile::name(&UtcTimestamp::now().strftime("%Y-%m-%d").to_string());
        assert_eq!(std::fs::read(base.join(&today)).unwrap(), b"line\n");
        let logs = std::fs::read_dir(&base).unwrap().flatten().filter(|e| e.file_name().to_string_lossy().ends_with(".log")).count();
        assert_eq!(logs, KEEP);
        assert!(base.join("other.txt").exists() && !base.join("agent.2020-01-01.log").exists());
        drop(log);
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn a_day_stops_growing_at_its_cap() {
        let base = std::env::temp_dir().join(format!("khandaq-logcap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let mut log = DailyFile::new(Arc::new(crate::dir::open(&base).unwrap()), 3, 100);
        for _ in 0..50 {
            log.write_all(b"0123456789\n").unwrap();
        }
        log.flush().unwrap();
        let today = DailyFile::name(&UtcTimestamp::now().strftime("%Y-%m-%d").to_string());
        let text = std::fs::read_to_string(base.join(&today)).unwrap();
        assert_eq!(text.matches("0123456789").count(), 9);
        assert!(text.ends_with(CAPPED), "{text}");
        assert_eq!(text.matches("limit").count(), 1);
        drop(log);
        // A restart the same day sees the full file and writes nothing more.
        let mut again = DailyFile::new(Arc::new(crate::dir::open(&base).unwrap()), 3, 100);
        again.write_all(b"more\n").unwrap();
        assert_eq!(std::fs::read_to_string(base.join(&today)).unwrap(), text);
        drop(again);
        std::fs::remove_dir_all(&base).unwrap();
    }
}
