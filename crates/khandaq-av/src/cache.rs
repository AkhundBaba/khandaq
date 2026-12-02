//! The verdict cache: files already found clean are not read again until
//! they change or the rules do.
//!
//! A key is the file's identity (volume serial + file index on Windows,
//! device + inode on Linux), so a renamed or moved file keeps its verdict and
//! a different file at the same path does not inherit one. An entry is valid
//! only while the file's size and modification time and the engine's
//! [`crate::engine::Engine::version`] (rules, known-bad hashes, trust and
//! unpacking settings) all match. Only clean verdicts are cached: a file with
//! a detection is always scanned again.
//!
//! On disk (`cache.bin`): a magic line, then fixed 40-byte little-endian
//! records `volume u64, index u64, size u64, mtime_ns u64, version u32,
//! flags u32`. At most [`MAX_ENTRIES`] are kept; the oldest go first.

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::UNIX_EPOCH;

const MAGIC: &[u8; 8] = b"KQVC0001";
const RECORD: usize = 40;
pub const MAX_ENTRIES: usize = 300_000;

/// The file was skipped because a trusted publisher signed it.
pub const FLAG_TRUSTED: u32 = 1;

/// Who a file is and what state it was in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileKey {
    pub volume: u64,
    pub index: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileState {
    pub size: u64,
    pub mtime_ns: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Entry {
    state: FileState,
    version: u32,
    flags: u32,
    /// Insertion order, for eviction.
    seq: u64,
}

#[derive(Debug, Default)]
pub struct VerdictCache {
    entries: HashMap<FileKey, Entry>,
    seq: u64,
    dirty: bool,
    pub hits: u64,
    pub misses: u64,
}

impl VerdictCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// The cached flags when `key` was clean in exactly this `state` under `version`.
    pub fn get(&mut self, key: FileKey, state: FileState, version: u32) -> Option<u32> {
        match self.entries.get(&key) {
            Some(e) if e.state == state && e.version == version => {
                self.hits += 1;
                Some(e.flags)
            }
            _ => {
                self.misses += 1;
                None
            }
        }
    }

    /// Records a clean verdict.
    pub fn put_clean(&mut self, key: FileKey, state: FileState, version: u32, flags: u32) {
        self.seq += 1;
        self.entries.insert(key, Entry { state, version, flags, seq: self.seq });
        self.dirty = true;
        if self.entries.len() > MAX_ENTRIES {
            self.evict(MAX_ENTRIES * 9 / 10);
        }
    }

    /// Forgets a file (it had a detection, or was quarantined).
    pub fn forget(&mut self, key: FileKey) {
        if self.entries.remove(&key).is_some() {
            self.dirty = true;
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.dirty = true;
    }

    fn evict(&mut self, keep: usize) {
        let mut seqs: Vec<u64> = self.entries.values().map(|e| e.seq).collect();
        seqs.sort_unstable();
        let cut = seqs.len().saturating_sub(keep);
        if let Some(&limit) = seqs.get(cut) {
            self.entries.retain(|_, e| e.seq >= limit);
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(MAGIC.len() + self.entries.len() * RECORD);
        out.extend_from_slice(MAGIC);
        let mut all: Vec<(&FileKey, &Entry)> = self.entries.iter().collect();
        all.sort_by_key(|(_, e)| e.seq);
        for (k, e) in all {
            out.extend_from_slice(&k.volume.to_le_bytes());
            out.extend_from_slice(&k.index.to_le_bytes());
            out.extend_from_slice(&e.state.size.to_le_bytes());
            out.extend_from_slice(&e.state.mtime_ns.to_le_bytes());
            out.extend_from_slice(&e.version.to_le_bytes());
            out.extend_from_slice(&e.flags.to_le_bytes());
        }
        out
    }

    /// Reads [`to_bytes`](Self::to_bytes) output; anything malformed is an empty cache.
    pub fn from_bytes(b: &[u8]) -> Self {
        let mut c = Self::new();
        if b.len() < MAGIC.len() || &b[..MAGIC.len()] != MAGIC || !(b.len() - MAGIC.len()).is_multiple_of(RECORD) {
            return c;
        }
        let u64_at = |r: &[u8], i: usize| u64::from_le_bytes(r[i..i + 8].try_into().unwrap_or([0; 8]));
        let u32_at = |r: &[u8], i: usize| u32::from_le_bytes(r[i..i + 4].try_into().unwrap_or([0; 4]));
        for r in b[MAGIC.len()..].as_chunks::<RECORD>().0.iter().take(MAX_ENTRIES) {
            c.seq += 1;
            let key = FileKey { volume: u64_at(r, 0), index: u64_at(r, 8) };
            let state = FileState { size: u64_at(r, 16), mtime_ns: u64_at(r, 24) };
            c.entries.insert(key, Entry { state, version: u32_at(r, 32), flags: u32_at(r, 36), seq: c.seq });
        }
        c
    }

    pub fn load(path: &Path) -> Self {
        std::fs::read(path).map(|b| Self::from_bytes(&b)).unwrap_or_default()
    }

    /// Writes the cache if it changed since the last save.
    pub fn save(&mut self, path: &Path) -> io::Result<()> {
        if !self.dirty {
            return Ok(());
        }
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = path.with_extension("bin.tmp");
        let mut f = File::create(&tmp)?;
        f.write_all(&self.to_bytes())?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, path)?;
        self.dirty = false;
        Ok(())
    }
}

pub fn cache_path() -> PathBuf {
    crate::config::data_dir().join("cache.bin")
}

static SHARED: Mutex<Option<VerdictCache>> = Mutex::new(None);

/// The process-wide cache, loaded from disk on first use.
pub fn shared() -> SharedCache {
    let mut g = SHARED.lock().unwrap_or_else(|e| e.into_inner());
    if g.is_none() {
        *g = Some(VerdictCache::load(&cache_path()));
    }
    SharedCache(g)
}

pub struct SharedCache(MutexGuard<'static, Option<VerdictCache>>);

impl std::ops::Deref for SharedCache {
    type Target = VerdictCache;
    fn deref(&self) -> &VerdictCache {
        self.0.as_ref().expect("loaded in shared()")
    }
}

impl std::ops::DerefMut for SharedCache {
    fn deref_mut(&mut self) -> &mut VerdictCache {
        self.0.as_mut().expect("loaded in shared()")
    }
}

/// Saves the shared cache (after a scan, and now and then from the file watch).
pub fn persist() {
    let path = cache_path();
    if let Err(e) = shared().save(&path) {
        tracing::warn!("verdict cache: cannot save {}: {e}", path.display());
    }
}

/// Identity and state of an open file.
pub fn identify(file: &File) -> Option<(FileKey, FileState)> {
    let meta = file.metadata().ok()?;
    let mtime_ns = meta.modified().ok()?.duration_since(UNIX_EPOCH).ok()?.as_nanos() as u64;
    let state = FileState { size: meta.len(), mtime_ns };
    Some((os::key(file, &meta)?, state))
}

#[cfg(windows)]
mod os {
    use std::fs::{File, Metadata};
    use std::os::windows::io::AsRawHandle;

    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::{BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle};

    use super::FileKey;

    pub fn key(file: &File, _meta: &Metadata) -> Option<FileKey> {
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        unsafe { GetFileInformationByHandle(HANDLE(file.as_raw_handle()), &mut info) }.ok()?;
        Some(FileKey {
            volume: u64::from(info.dwVolumeSerialNumber),
            index: (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow),
        })
    }
}

#[cfg(unix)]
mod os {
    use std::fs::{File, Metadata};
    use std::os::unix::fs::MetadataExt;

    use super::FileKey;

    pub fn key(_file: &File, meta: &Metadata) -> Option<FileKey> {
        Some(FileKey { volume: meta.dev(), index: meta.ino() })
    }
}

/// FNV-1a, for the engine's version stamp.
pub fn fnv1a(parts: &[&[u8]]) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for p in parts {
        for &b in *p {
            h ^= u32::from(b);
            h = h.wrapping_mul(0x0100_0193);
        }
        // Separator so ("ab","c") != ("a","bc").
        h ^= 0xff;
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

/// Reads at most `n` bytes from the start of `path` (magic-number checks).
pub fn head(path: &Path, n: usize) -> Vec<u8> {
    let mut buf = Vec::with_capacity(n);
    if let Ok(f) = File::open(path) {
        let _ = f.take(n as u64).read_to_end(&mut buf);
    }
    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    const K: FileKey = FileKey { volume: 7, index: 42 };
    const S: FileState = FileState { size: 100, mtime_ns: 5 };

    #[test]
    fn hit_only_when_state_and_version_match() {
        let mut c = VerdictCache::new();
        assert_eq!(c.get(K, S, 1), None);
        c.put_clean(K, S, 1, FLAG_TRUSTED);
        assert_eq!(c.get(K, S, 1), Some(FLAG_TRUSTED));
        assert_eq!(c.get(K, FileState { size: 101, ..S }, 1), None, "size changed");
        assert_eq!(c.get(K, FileState { mtime_ns: 6, ..S }, 1), None, "modified");
        assert_eq!(c.get(K, S, 2), None, "rules changed");
        assert_eq!(c.get(FileKey { index: 43, ..K }, S, 1), None, "another file");
        c.forget(K);
        assert_eq!(c.get(K, S, 1), None);
        assert_eq!((c.hits, c.misses), (1, 6));
    }

    #[test]
    fn round_trips_and_rejects_garbage() {
        let mut c = VerdictCache::new();
        c.put_clean(K, S, 9, 0);
        c.put_clean(FileKey { volume: 1, index: 2 }, FileState { size: 3, mtime_ns: 4 }, 9, FLAG_TRUSTED);
        let b = c.to_bytes();
        assert_eq!(b.len(), 8 + 2 * RECORD);
        let mut back = VerdictCache::from_bytes(&b);
        assert_eq!(back.len(), 2);
        assert_eq!(back.get(K, S, 9), Some(0));
        assert!(VerdictCache::from_bytes(b"KQVC0001short").is_empty());
        assert!(VerdictCache::from_bytes(&b[1..]).is_empty());

        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("cache.bin");
        c.save(&p).unwrap();
        assert_eq!(VerdictCache::load(&p).len(), 2);
        assert!(VerdictCache::load(&dir.path().join("missing")).is_empty());
    }

    #[test]
    fn evicts_oldest_beyond_the_cap() {
        let mut c = VerdictCache::new();
        for i in 0..10 {
            c.put_clean(FileKey { volume: 0, index: i }, S, 1, 0);
        }
        c.evict(4);
        assert_eq!(c.len(), 4);
        assert!(c.get(FileKey { volume: 0, index: 9 }, S, 1).is_some());
        assert!(c.get(FileKey { volume: 0, index: 0 }, S, 1).is_none());
    }

    #[test]
    fn identifies_files_by_identity_not_path() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a.txt");
        std::fs::write(&a, b"x").unwrap();
        let (k1, s1) = identify(&File::open(&a).unwrap()).unwrap();
        let b = dir.path().join("b.txt");
        std::fs::rename(&a, &b).unwrap();
        let (k2, s2) = identify(&File::open(&b).unwrap()).unwrap();
        assert_eq!((k1, s1), (k2, s2), "a rename keeps the identity");
        std::fs::write(dir.path().join("c.txt"), b"x").unwrap();
        let (k3, _) = identify(&File::open(dir.path().join("c.txt")).unwrap()).unwrap();
        assert_ne!(k1, k3);
        assert_ne!(fnv1a(&[b"ab", b"c"]), fnv1a(&[b"a", b"bc"]));
    }
}
