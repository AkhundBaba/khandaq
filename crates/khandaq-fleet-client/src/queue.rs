//! On-disk upload queue: one JSON file per pending upload, named so that a
//! directory listing sorts oldest first. Survives agent restarts and server
//! outages; when it grows past `max_items` the oldest uploads are dropped,
//! since a newer report supersedes them.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use khandaq_fleet_proto::ReportUpload;
use khandaq_time::UtcTimestamp;

pub struct Queue {
    dir: PathBuf,
    max_items: usize,
}

impl Queue {
    pub fn open(dir: impl Into<PathBuf>, max_items: usize) -> io::Result<Self> {
        let dir = dir.into();
        fs::create_dir_all(&dir)?;
        Ok(Self { dir, max_items: max_items.max(1) })
    }

    pub fn push(&self, upload: &ReportUpload) -> io::Result<PathBuf> {
        let json = serde_json::to_vec(upload).map_err(io::Error::other)?;
        let mut suffix = [0u8; 4];
        getrandom::fill(&mut suffix).map_err(|e| io::Error::other(e.to_string()))?;
        let name = format!("{:020}-{:08x}.json", UtcTimestamp::now().timestamp_nanos_opt().unwrap_or_default(), u32::from_le_bytes(suffix));
        let tmp = self.dir.join(format!("{name}.tmp"));
        let path = self.dir.join(name);
        fs::write(&tmp, json)?;
        fs::rename(&tmp, &path)?;
        self.trim()?;
        Ok(path)
    }

    /// Pending files, oldest first.
    pub fn pending(&self) -> io::Result<Vec<PathBuf>> {
        let mut files: Vec<PathBuf> = fs::read_dir(&self.dir)?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().is_some_and(|x| x == "json"))
            .collect();
        files.sort();
        Ok(files)
    }

    pub fn len(&self) -> usize {
        self.pending().map(|p| p.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn load(path: &Path) -> io::Result<ReportUpload> {
        let bytes = fs::read(path)?;
        serde_json::from_slice(&bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    pub fn remove(path: &Path) -> io::Result<()> {
        match fs::remove_file(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            other => other,
        }
    }

    fn trim(&self) -> io::Result<()> {
        let files = self.pending()?;
        if files.len() > self.max_items {
            for old in &files[..files.len() - self.max_items] {
                tracing::warn!(file = %old.display(), "fleet queue full; dropping oldest upload");
                Self::remove(old)?;
            }
        }
        Ok(())
    }
}
