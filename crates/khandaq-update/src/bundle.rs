//! Offline bundles: a channel snapshot in one file, for air-gapped machines.
//! `.kqbundle` holds content (`khandaq feeds import`), `.kqrelease` a
//! release (`khandaq self-update import`).
//!
//! A zip holding `manifest.json`, `manifest.json.sig`, `timestamp.json`,
//! `timestamp.json.sig` and artifacts at their manifest paths. The zip is
//! only a container: trust comes from the signed manifest and timestamp,
//! checked as online (except the timestamp's expiry, see
//! [`crate::Freshness::Offline`]), and every file is checked against its
//! size and SHA-256 before use. Entries the manifest does not list are
//! ignored; a `.kqrelease` may leave out other platforms' packages.
//!
//! A content file with an [`crate::Encoded`] copy is carried encoded only
//! (at `encoded.path`), so no plain rule text lands on the disk that holds
//! the bundle; [`Bundle::read_entry`] returns it checked but still encoded.

use std::fs::File;
use std::io::{Read, Seek, Write};
use std::path::Path;

use zip::ZipArchive;
use zip::write::SimpleFileOptions;

use crate::{Artifact, Error, MAX_MANIFEST, MAX_SIGNATURE, MAX_TIMESTAMP, Signed, verify_bytes};

pub const MANIFEST: &str = "manifest.json";
pub const SIGNATURE: &str = "manifest.json.sig";
pub const TIMESTAMP: &str = "timestamp.json";
pub const TIMESTAMP_SIGNATURE: &str = "timestamp.json.sig";
/// Content bundles.
pub const EXTENSION: &str = "kqbundle";
/// Release bundles.
pub const RELEASE_EXTENSION: &str = "kqrelease";

/// What [`Bundle::read_entry`] found, already checked against the manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entry {
    Plain(Vec<u8>),
    /// The artifact's [`crate::Encoded`] copy: decode it, then check the
    /// result against the artifact's own size and SHA-256.
    Encoded(Vec<u8>),
}

pub struct Bundle<R> {
    zip: ZipArchive<R>,
    pub manifest: Vec<u8>,
    pub signature: String,
    pub timestamp: Vec<u8>,
    pub timestamp_signature: String,
}

fn zip_err(e: zip::result::ZipError) -> Error {
    Error::Io(format!("bundle: {e}"))
}

fn read_entry<R: Read + Seek>(zip: &mut ZipArchive<R>, name: &str, limit: u64) -> Result<Vec<u8>, Error> {
    let entry = zip.by_name(name).map_err(|_| Error::Io(format!("bundle has no {name}")))?;
    let mut out = Vec::new();
    entry.take(limit + 1).read_to_end(&mut out).map_err(|e| Error::Io(format!("bundle {name}: {e}")))?;
    if out.len() as u64 > limit {
        return Err(Error::TooLarge("bundle entry"));
    }
    Ok(out)
}

impl Bundle<File> {
    pub fn open(path: &Path) -> Result<Self, Error> {
        let f = File::open(path).map_err(|e| Error::Io(format!("{}: {e}", path.display())))?;
        Self::new(f)
    }
}

impl<R: Read + Seek> Bundle<R> {
    pub fn new(reader: R) -> Result<Self, Error> {
        let mut zip = ZipArchive::new(reader).map_err(zip_err)?;
        let manifest = read_entry(&mut zip, MANIFEST, MAX_MANIFEST as u64)?;
        let text = |zip: &mut ZipArchive<R>, name| {
            String::from_utf8(read_entry(zip, name, MAX_SIGNATURE as u64)?).map_err(|_| Error::SignatureFormat("not UTF-8".into()))
        };
        let signature = text(&mut zip, SIGNATURE)?;
        let timestamp = read_entry(&mut zip, TIMESTAMP, MAX_TIMESTAMP as u64)?;
        let timestamp_signature = text(&mut zip, TIMESTAMP_SIGNATURE)?;
        Ok(Self { zip, manifest, signature, timestamp, timestamp_signature })
    }

    /// The four signed files, for [`crate::verify`].
    pub fn signed(&self) -> Signed<'_> {
        Signed {
            manifest: &self.manifest,
            signature: &self.signature,
            timestamp: &self.timestamp,
            timestamp_signature: &self.timestamp_signature,
        }
    }

    /// Whether the bundle carries `a`, plain or encoded (a release bundle
    /// may leave out other platforms).
    pub fn has(&self, a: &Artifact) -> bool {
        self.zip.index_for_name(&a.path).is_some() || a.encoded_known().is_some_and(|e| self.zip.index_for_name(&e.path).is_some())
    }

    /// `a` as the bundle carries it: its encoded copy when the manifest
    /// names one this version can decode and the bundle holds it (checked
    /// against the signed `encoded` size and SHA-256, not yet decoded),
    /// else the plain file (checked against the artifact's own).
    pub fn read_entry(&mut self, a: &Artifact) -> Result<Entry, Error> {
        if let Some(e) = a.encoded_known()
            && self.zip.index_for_name(&e.path).is_some()
        {
            return self.read(&e).map(Entry::Encoded);
        }
        self.read(a).map(Entry::Plain)
    }

    /// One artifact streamed to `dest`, then checked against its size and SHA-256.
    pub fn extract(&mut self, a: &Artifact, dest: &Path) -> Result<(), Error> {
        let io = |e: std::io::Error| Error::Io(format!("{}: {e}", dest.display()));
        {
            let entry = self.zip.by_name(&a.path).map_err(|_| Error::Io(format!("bundle has no {}", a.path)))?;
            let mut out = File::create(dest).map_err(io)?;
            let n = std::io::copy(&mut entry.take(a.size + 1), &mut out).map_err(io)?;
            out.flush().map_err(io)?;
            if n > a.size {
                return Err(Error::SizeMismatch { expected: a.size, got: n });
            }
        }
        crate::verify_file(a, dest)
    }

    /// One artifact's bytes, checked against its size and SHA-256.
    pub fn read(&mut self, a: &Artifact) -> Result<Vec<u8>, Error> {
        let bytes = read_entry(&mut self.zip, &a.path, a.size)?;
        verify_bytes(a, &bytes)?;
        Ok(bytes)
    }
}

/// Writes a bundle: the signed manifest and timestamp plus `files` (path, bytes).
pub fn write<W: Write + Seek>(out: W, signed: Signed<'_>, files: &[(&str, &[u8])]) -> Result<(), Error> {
    let io = |e: std::io::Error| Error::Io(format!("bundle: {e}"));
    let mut zip = zip::ZipWriter::new(out);
    let opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
    let head = [
        (MANIFEST, signed.manifest),
        (SIGNATURE, signed.signature.as_bytes()),
        (TIMESTAMP, signed.timestamp),
        (TIMESTAMP_SIGNATURE, signed.timestamp_signature.as_bytes()),
    ];
    for (name, bytes) in head.into_iter().chain(files.iter().copied()) {
        zip.start_file(name, opts).map_err(zip_err)?;
        zip.write_all(bytes).map_err(io)?;
    }
    zip.finish().map_err(zip_err)?;
    Ok(())
}
