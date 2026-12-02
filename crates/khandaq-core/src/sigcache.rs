//! Answers about a file that are slow to get and fixed while the file does
//! not change (who signed it), kept in memory and on disk, keyed by path,
//! size and modification time.
//!
//! WinVerifyTrust and `codesign` take milliseconds to seconds per file, and
//! the start-up checks ask about the same few hundred files every scan. A
//! cached answer is reused for at most [`TTL`], and only while the file's
//! size and modification time are what they were. (Someone who replaces a
//! signed file and restores both would be believed for up to [`TTL`]: the
//! same trade-off the antivirus verdict cache makes.) Unreadable files are
//! never cached.
//!
//! The file lives in the feed cache folder ([`crate::cache`]), so an
//! elevated process only reads the machine-wide copy.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;

use crate::cache;

const FILE: &str = "file_answers.json";
/// How long an answer is reused.
pub const TTL: Duration = Duration::from_secs(12 * 60 * 60);
const MAX_ENTRIES: usize = 20_000;

#[derive(Clone, Serialize, Deserialize)]
struct Entry {
    size: u64,
    mtime: (u64, u32),
    /// Unix seconds when the answer was computed.
    at: u64,
    value: Value,
}

#[derive(Default)]
struct Store {
    loaded: bool,
    dirty: bool,
    entries: HashMap<String, Entry>,
}

static STORE: std::sync::LazyLock<Mutex<Store>> = std::sync::LazyLock::new(Mutex::default);

fn lock() -> std::sync::MutexGuard<'static, Store> {
    STORE.lock().unwrap_or_else(|e| e.into_inner())
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn stamp(path: &Path) -> Option<(u64, (u64, u32))> {
    let meta = std::fs::metadata(path).ok().filter(|m| m.is_file())?;
    let d = meta.modified().ok()?.duration_since(UNIX_EPOCH).ok()?;
    Some((meta.len(), (d.as_secs(), d.subsec_nanos())))
}

fn load(store: &mut Store) {
    if store.loaded {
        return;
    }
    store.loaded = true;
    store.entries = cache::newest(FILE)
        .and_then(|(p, _)| std::fs::read_to_string(p).ok())
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default();
}

/// The answer for `path` in namespace `ns`: the remembered one while it is
/// valid, else `compute()`, remembered. `compute` runs outside the lock, so
/// callers on several threads work in parallel.
pub fn cached<T: Serialize + DeserializeOwned>(ns: &str, path: &Path, compute: impl FnOnce() -> T) -> T {
    let Some((size, mtime)) = stamp(path) else { return compute() };
    let key = format!("{ns}|{}", path.to_string_lossy().to_lowercase());
    {
        let mut s = lock();
        load(&mut s);
        if let Some(e) = s.entries.get(&key)
            && e.size == size
            && e.mtime == mtime
            && now().checked_sub(e.at).is_some_and(|age| age < TTL.as_secs())
            && let Ok(v) = serde_json::from_value::<T>(e.value.clone())
        {
            return v;
        }
    }
    let value = compute();
    if let Ok(v) = serde_json::to_value(&value) {
        let mut s = lock();
        s.entries.insert(key, Entry { size, mtime, at: now(), value: v });
        s.dirty = true;
    }
    value
}

/// Writes the answers to disk when any was added. Call once at the end of a check.
pub fn flush() {
    let body = {
        let mut s = lock();
        if !s.dirty {
            return;
        }
        let t = now();
        s.entries.retain(|_, e| t.saturating_sub(e.at) < TTL.as_secs());
        if s.entries.len() > MAX_ENTRIES {
            let mut by_age: Vec<(String, u64)> = s.entries.iter().map(|(k, e)| (k.clone(), e.at)).collect();
            by_age.sort_by_key(|(_, at)| *at);
            for (k, _) in by_age.into_iter().take(s.entries.len() - MAX_ENTRIES) {
                s.entries.remove(&k);
            }
        }
        s.dirty = false;
        serde_json::to_string(&s.entries).ok()
    };
    if let Some(body) = body {
        cache::store(FILE, &body);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn answers_are_reused_until_the_file_changes() {
        let dir = std::env::temp_dir().join(format!("kq-sigcache-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("a.bin");
        std::fs::write(&f, b"one").unwrap();
        let calls = AtomicUsize::new(0);
        let ask = |f: &Path| cached("t", f, || calls.fetch_add(1, Ordering::SeqCst) + 100);
        let first = ask(&f);
        assert_eq!(ask(&f), first);
        assert_eq!(calls.load(Ordering::SeqCst), 1, "second call came from the cache");
        std::fs::write(&f, b"changed size").unwrap();
        assert_ne!(ask(&f), first, "a changed file is asked again");
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        // A file that does not exist is never cached.
        let gone = dir.join("missing.bin");
        ask(&gone);
        ask(&gone);
        assert_eq!(calls.load(Ordering::SeqCst), 4);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
