//! Looking inside containers: zip (and Office Open XML), 7z, ISO 9660 disk
//! images, CAB, OLE compound files (MSI installers, legacy Office, the VBA
//! project inside macro-enabled documents) and OneNote.
//!
//! Pure Rust, permissive licences only: `zip` (MIT), `sevenz-rust2`
//! (Apache-2.0), `cab` (MIT), `cfb` (MIT); ISO 9660, OneNote embedded files
//! and the MS-OVBA decompression of VBA source are parsed here.
//!
//! Everything is bounded by [`Limits`]: nesting depth, members, bytes per
//! member, bytes in total and the compression ratio (bomb guard). A limit
//! that is hit is noted, never an error; a member whose ratio is absurd is
//! not decompressed and the container is marked as a likely bomb.
//!
//! VHD and VHDX images are recognised but not unpacked: that needs NTFS and
//! FAT readers, which are not written yet. Their bytes are still scanned as
//! they are (a fixed VHD stores files uncompressed).

use std::io::{Cursor, Read};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limits {
    /// Containers inside containers, counting the outer one as 1.
    pub max_depth: u8,
    pub max_members: usize,
    pub max_member_size: u64,
    pub max_total: u64,
    /// Uncompressed / compressed above this (for members over 1 MB) is a bomb.
    pub max_ratio: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self { max_depth: 3, max_members: 2_000, max_member_size: 32 * 1024 * 1024, max_total: 128 * 1024 * 1024, max_ratio: 200 }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Zip,
    SevenZ,
    Iso,
    Cab,
    Ole,
    OneNote,
    Vhd,
    Vhdx,
}

impl Kind {
    /// Containers whose contents do not inherit the Mark of the Web when
    /// opened or extracted on Windows (ISO/IMG and VHD mount without it;
    /// 7-Zip does not pass it on by default).
    pub fn bypasses_motw(self) -> bool {
        matches!(self, Kind::Iso | Kind::Vhd | Kind::Vhdx | Kind::SevenZ)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Zip => "zip",
            Kind::SevenZ => "7z",
            Kind::Iso => "iso",
            Kind::Cab => "cab",
            Kind::Ole => "ole",
            Kind::OneNote => "onenote",
            Kind::Vhd => "vhd",
            Kind::Vhdx => "vhdx",
        }
    }
}

const OLE_MAGIC: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
const SEVENZ_MAGIC: [u8; 6] = [b'7', b'z', 0xBC, 0xAF, 0x27, 0x1C];
/// {7B5C52E4-D88C-4DA7-AEB1-5378D02996D3}: a OneNote section file.
const ONENOTE_MAGIC: [u8; 16] = [0xE4, 0x52, 0x5C, 0x7B, 0x8C, 0xD8, 0xA7, 0x4D, 0xAE, 0xB1, 0x53, 0x78, 0xD0, 0x29, 0x96, 0xD3];
/// {BDE316E7-2665-4511-A4C4-8D4D0B7A9EAC}: FileDataStoreObject, an embedded file.
const ONENOTE_FILE_DATA: [u8; 16] = [0xE7, 0x16, 0xE3, 0xBD, 0x65, 0x26, 0x11, 0x45, 0xA4, 0xC4, 0x8D, 0x4D, 0x0B, 0x7A, 0x9E, 0xAC];

/// What kind of container `data` is, by its magic bytes.
pub fn detect(data: &[u8]) -> Option<Kind> {
    if data.starts_with(b"PK\x03\x04") || data.starts_with(b"PK\x05\x06") {
        Some(Kind::Zip)
    } else if data.starts_with(&SEVENZ_MAGIC) {
        Some(Kind::SevenZ)
    } else if data.starts_with(b"MSCF") {
        Some(Kind::Cab)
    } else if data.starts_with(&OLE_MAGIC) {
        Some(Kind::Ole)
    } else if data.starts_with(&ONENOTE_MAGIC) {
        Some(Kind::OneNote)
    } else if data.starts_with(b"vhdxfile") {
        Some(Kind::Vhdx)
    } else if data.starts_with(b"conectix") || (data.len() >= 512 && &data[data.len() - 512..data.len() - 504] == b"conectix") {
        Some(Kind::Vhd)
    } else if data.len() > 0x8006 && &data[0x8001..0x8006] == b"CD001" {
        Some(Kind::Iso)
    } else {
        None
    }
}

/// File types that run code when opened, or carry something that does.
pub fn is_risky_name(name: &str) -> bool {
    let ext = name.rsplit(['/', '\\']).next().unwrap_or(name).rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase());
    matches!(
        ext.as_deref(),
        Some(
            "exe"
                | "dll"
                | "scr"
                | "com"
                | "pif"
                | "cpl"
                | "msi"
                | "msp"
                | "bat"
                | "cmd"
                | "vbs"
                | "vbe"
                | "js"
                | "jse"
                | "wsf"
                | "wsh"
                | "hta"
                | "ps1"
                | "psm1"
                | "lnk"
                | "url"
                | "iso"
                | "img"
                | "vhd"
                | "vhdx"
                | "jar"
                | "chm"
                | "one"
                | "docm"
                | "xlsm"
                | "pptm"
                | "dotm"
                | "xlam"
                | "reg"
                | "inf"
                | "sys"
                | "appx"
                | "msix"
                | "appinstaller"
                | "application"
                | "xll"
                | "wll"
                | "library-ms"
                | "searchconnector-ms"
                | "sh"
                | "py"
                | "elf"
                | "so"
                | "desktop"
                | "deb"
                | "run"
                | "appimage"
        )
    )
}

/// What one unpacking found.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Summary {
    pub kind: Option<Kind>,
    /// Members handed to the visitor, at any depth.
    pub members: usize,
    /// Members (any depth) whose names are [`is_risky_name`].
    pub risky: Vec<String>,
    /// Members that were encrypted and could not be read.
    pub encrypted: usize,
    /// A member decompressed to far more than its stored size.
    pub bomb: bool,
    /// Limits that were hit, and formats that could not be read.
    pub notes: Vec<String>,
}

struct Budget<'a> {
    limits: Limits,
    total: u64,
    summary: Summary,
    visit: &'a mut dyn FnMut(&str, &[u8]),
    stopped: bool,
}

impl Budget<'_> {
    fn note(&mut self, n: impl Into<String>) {
        let n = n.into();
        if self.summary.notes.len() < 20 && !self.summary.notes.contains(&n) {
            self.summary.notes.push(n);
        }
    }

    /// Whether a member of `size` bytes (stored as `stored`) may be read.
    fn admit(&mut self, name: &str, size: u64, stored: Option<u64>) -> bool {
        if self.stopped {
            return false;
        }
        if self.summary.members >= self.limits.max_members {
            self.note(format!("more than {} members; the rest were not scanned", self.limits.max_members));
            self.stopped = true;
            return false;
        }
        if let Some(stored) = stored
            && size > 1024 * 1024
            && size / stored.max(1) > self.limits.max_ratio
        {
            self.summary.bomb = true;
            self.note(format!("{name}: {size} bytes from {stored} stored; not decompressed (likely decompression bomb)"));
            return false;
        }
        if size > self.limits.max_member_size {
            self.note(format!("{name}: larger than {} MB; not scanned", self.limits.max_member_size / (1024 * 1024)));
            return false;
        }
        if self.total + size > self.limits.max_total {
            self.note(format!("more than {} MB unpacked; the rest were not scanned", self.limits.max_total / (1024 * 1024)));
            self.stopped = true;
            return false;
        }
        true
    }

    /// Reads at most the member limit; `None` (noted) when it is larger than declared.
    fn read(&mut self, name: &str, r: &mut dyn Read) -> Option<Vec<u8>> {
        let mut buf = Vec::new();
        let cap = self.limits.max_member_size.min(self.limits.max_total.saturating_sub(self.total));
        match r.take(cap + 1).read_to_end(&mut buf) {
            Ok(_) if buf.len() as u64 > cap => {
                self.summary.bomb |= cap == self.limits.max_member_size;
                self.note(format!("{name}: more data than declared; stopped at {} MB", cap / (1024 * 1024)));
                None
            }
            Ok(_) => Some(buf),
            Err(e) => {
                self.note(format!("{name}: {e}"));
                None
            }
        }
    }

    /// Hands a member to the visitor, then looks inside it if it is a container.
    fn member(&mut self, path: &str, data: &[u8], depth: u8) {
        self.total += data.len() as u64;
        self.summary.members += 1;
        if is_risky_name(path) && self.summary.risky.len() < 50 {
            self.summary.risky.push(path.to_string());
        }
        (self.visit)(path, data);
        if let Some(kind) = detect(data) {
            if depth < self.limits.max_depth {
                walk(kind, path, data, depth + 1, self);
            } else {
                self.note(format!("{path}: nested more than {} levels; not unpacked", self.limits.max_depth));
            }
        }
    }
}

/// Unpacks `data` (named `name`), calling `visit(member path, bytes)` for
/// every member at every depth. Returns `Summary::kind == None` for files
/// that are not containers.
pub fn unpack(name: &str, data: &[u8], limits: Limits, visit: &mut dyn FnMut(&str, &[u8])) -> Summary {
    let Some(kind) = detect(data) else { return Summary::default() };
    let mut b = Budget { limits, total: 0, summary: Summary { kind: Some(kind), ..Default::default() }, visit, stopped: false };
    walk(kind, name, data, 1, &mut b);
    b.summary
}

fn walk(kind: Kind, prefix: &str, data: &[u8], depth: u8, b: &mut Budget<'_>) {
    let join = |n: &str| format!("{prefix}/{}", n.trim_start_matches(['/', '\\']));
    match kind {
        Kind::Zip => zip_members(data, depth, b, &join),
        Kind::SevenZ => sevenz_members(data, depth, b, &join),
        Kind::Cab => cab_members(data, depth, b, &join),
        Kind::Ole => ole_members(data, depth, b, &join),
        Kind::Iso => {
            for (name, offset, size) in iso_files(data, b.limits.max_members) {
                if !b.admit(&name, size, None) {
                    continue;
                }
                let end = (offset as usize).saturating_add(size as usize).min(data.len());
                if let Some(slice) = data.get(offset as usize..end) {
                    b.member(&join(&name), slice, depth);
                }
            }
        }
        Kind::OneNote => {
            for (i, (offset, size)) in onenote_files(data).into_iter().enumerate() {
                let name = format!("embedded-{}", i + 1);
                if b.admit(&name, size as u64, None) {
                    b.member(&join(&name), &data[offset..offset + size], depth);
                }
            }
        }
        Kind::Vhd | Kind::Vhdx => b.note(format!("{prefix}: {} disk image; files inside are not unpacked", kind.as_str())),
    }
}

fn zip_members(data: &[u8], depth: u8, b: &mut Budget<'_>, join: &dyn Fn(&str) -> String) {
    let mut z = match zip::ZipArchive::new(Cursor::new(data)) {
        Ok(z) => z,
        Err(e) => return b.note(format!("zip: {e}")),
    };
    for i in 0..z.len() {
        if b.stopped {
            break;
        }
        let mut f = match z.by_index(i) {
            Ok(f) => f,
            Err(zip::result::ZipError::UnsupportedArchive(msg)) if msg.to_ascii_lowercase().contains("password") => {
                b.summary.encrypted += 1;
                continue;
            }
            Err(e) => {
                b.note(format!("zip member {i}: {e}"));
                continue;
            }
        };
        if f.is_dir() {
            continue;
        }
        let name = f.name().map(|n| n.into_owned()).unwrap_or_else(|_| format!("member-{i}"));
        if f.encrypted() {
            b.summary.encrypted += 1;
            if is_risky_name(&name) && b.summary.risky.len() < 50 {
                b.summary.risky.push(join(&name));
            }
            continue;
        }
        if !b.admit(&name, f.size(), Some(f.compressed_size())) {
            continue;
        }
        if let Some(bytes) = b.read(&name, &mut f) {
            drop(f);
            b.member(&join(&name), &bytes, depth);
        }
    }
}

fn sevenz_members(data: &[u8], depth: u8, b: &mut Budget<'_>, join: &dyn Fn(&str) -> String) {
    let mut r = match sevenz_rust2::ArchiveReader::new(Cursor::new(data), sevenz_rust2::Password::empty()) {
        Ok(r) => r,
        Err(e) => {
            let msg = e.to_string();
            if msg.to_ascii_lowercase().contains("password") {
                b.summary.encrypted += 1;
            }
            return b.note(format!("7z: {msg}"));
        }
    };
    let mut out: Vec<(String, Vec<u8>)> = Vec::new();
    let res = r.for_each_entries(|entry, reader| {
        if b.stopped {
            return Ok(false);
        }
        if entry.is_directory || !entry.has_stream {
            return Ok(true);
        }
        // Solid blocks report the block's packed size on one entry only, so the ratio check uses the whole archive.
        if !b.admit(&entry.name, entry.size, Some(entry.compressed_size.max(data.len() as u64))) {
            // Drain this entry so the next one can be read.
            std::io::copy(&mut reader.take(entry.size.min(b.limits.max_member_size)), &mut std::io::sink())?;
            return Ok(true);
        }
        if let Some(bytes) = b.read(&entry.name, reader) {
            b.total += bytes.len() as u64;
            out.push((entry.name.clone(), bytes));
        }
        Ok(true)
    });
    if let Err(e) = res {
        b.note(format!("7z: {e}"));
    }
    for (name, bytes) in out {
        b.total -= bytes.len() as u64;
        b.member(&join(&name), &bytes, depth);
    }
}

fn cab_members(data: &[u8], depth: u8, b: &mut Budget<'_>, join: &dyn Fn(&str) -> String) {
    let mut cab = match cab::Cabinet::new(Cursor::new(data)) {
        Ok(c) => c,
        Err(e) => return b.note(format!("cab: {e}")),
    };
    let files: Vec<(String, u64)> = cab
        .folder_entries()
        .flat_map(|f| f.file_entries().map(|e| (e.name().to_string(), u64::from(e.uncompressed_size()))).collect::<Vec<_>>())
        .collect();
    let stored = data.len() as u64;
    for (name, size) in files {
        if !b.admit(&name, size, Some(stored)) {
            continue;
        }
        // cab 0.6.0 panics (index out of bounds) on a file whose folder offset
        // lies past the folder's data blocks; fixed upstream, not released.
        // A crafted cabinet must not stop the scan: treat it as damaged.
        let read = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| cab.read_file(&name).map(|mut r| b.read(&name, &mut r))));
        match read {
            Ok(Ok(Some(bytes))) => b.member(&join(&name), &bytes, depth),
            Ok(Ok(None)) => {}
            Ok(Err(e)) => b.note(format!("cab {name}: {e}")),
            Err(_) => return b.note(format!("cab {name}: damaged cabinet")),
        }
    }
}

fn ole_members(data: &[u8], depth: u8, b: &mut Budget<'_>, join: &dyn Fn(&str) -> String) {
    let mut ole = match cfb::CompoundFile::open(Cursor::new(data)) {
        Ok(c) => c,
        Err(e) => return b.note(format!("ole: {e}")),
    };
    let streams: Vec<(std::path::PathBuf, u64)> = ole.walk().filter(|e| e.is_stream()).map(|e| (e.path().to_path_buf(), e.len())).collect();
    let mut dirs = Vec::new();
    for (path, len) in &streams {
        let name = ole_name(path);
        if name.to_ascii_lowercase().ends_with("vba/dir") {
            dirs.push(path.clone());
        }
        if !b.admit(&name, *len, None) {
            continue;
        }
        let bytes = match ole.open_stream(path) {
            Ok(mut s) => b.read(&name, &mut s),
            Err(e) => {
                b.note(format!("ole {name}: {e}"));
                None
            }
        };
        if let Some(bytes) = bytes {
            b.member(&join(&name), &bytes, depth);
        }
    }
    // VBA projects: decompressed module source, as `<storage>/VBA/<module>.vba`.
    for dir in dirs {
        let Some(storage) = dir.parent().map(std::path::Path::to_path_buf) else { continue };
        let Ok(mut s) = ole.open_stream(&dir) else { continue };
        let mut raw = Vec::new();
        if s.read_to_end(&mut raw).is_err() {
            continue;
        }
        let Some(dir_data) = ovba_decompress(&raw) else {
            b.note("VBA dir stream could not be decompressed");
            continue;
        };
        for (module, offset) in vba_modules(&dir_data) {
            let path = storage.join(&module);
            let Ok(mut s) = ole.open_stream(&path) else { continue };
            let mut raw = Vec::new();
            if s.read_to_end(&mut raw).is_err() || offset as usize >= raw.len() {
                continue;
            }
            if let Some(source) = ovba_decompress(&raw[offset as usize..]) {
                let name = format!("{}.vba", ole_name(&path));
                if b.admit(&name, source.len() as u64, None) {
                    b.member(&join(&name), &source, depth);
                }
            }
        }
    }
}

fn ole_name(p: &std::path::Path) -> String {
    p.to_string_lossy().replace('\\', "/").trim_start_matches('/').chars().filter(|c| !c.is_control()).collect()
}

/// MS-OVBA 2.4.1 decompression of a CompressedContainer. Returns what was
/// decoded before any malformed chunk; `None` when the signature byte is wrong.
pub fn ovba_decompress(data: &[u8]) -> Option<Vec<u8>> {
    if data.first() != Some(&1) {
        return None;
    }
    let mut out = Vec::new();
    let mut pos = 1usize;
    while pos + 2 <= data.len() {
        let header = u16::from_le_bytes([data[pos], data[pos + 1]]);
        let size = usize::from(header & 0x0FFF) + 3;
        let compressed = header & 0x8000 != 0;
        if (header >> 12) & 0x7 != 0b011 {
            break;
        }
        let chunk_end = (pos + size).min(data.len());
        pos += 2;
        let start = out.len();
        if !compressed {
            let end = (pos + 4096).min(data.len());
            out.extend_from_slice(&data[pos..end]);
            pos = end;
            continue;
        }
        while pos < chunk_end {
            let flags = data[pos];
            pos += 1;
            for bit in 0..8 {
                if pos >= chunk_end {
                    break;
                }
                if flags >> bit & 1 == 0 {
                    out.push(data[pos]);
                    pos += 1;
                } else {
                    if pos + 2 > chunk_end {
                        return Some(out);
                    }
                    let token = u16::from_le_bytes([data[pos], data[pos + 1]]);
                    pos += 2;
                    let d = out.len() - start;
                    let mut bits = 4u32;
                    while (1usize << bits) < d {
                        bits += 1;
                    }
                    let length_mask = 0xFFFFu16 >> bits;
                    let length = usize::from(token & length_mask) + 3;
                    let offset = usize::from((token & !length_mask) >> (16 - bits)) + 1;
                    if offset > d {
                        return Some(out);
                    }
                    for _ in 0..length {
                        out.push(out[out.len() - offset]);
                    }
                }
            }
        }
        pos = chunk_end;
    }
    Some(out)
}

/// (module stream name, source offset) from a decompressed VBA `dir` stream.
pub fn vba_modules(dir: &[u8]) -> Vec<(String, u32)> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut name: Option<String> = None;
    while pos + 6 <= dir.len() {
        let id = u16::from_le_bytes([dir[pos], dir[pos + 1]]);
        let mut size = u32::from_le_bytes([dir[pos + 2], dir[pos + 3], dir[pos + 4], dir[pos + 5]]) as usize;
        // PROJECTVERSION says 4 but carries 6 bytes.
        if id == 0x0009 {
            size = 6;
        }
        let data_at = pos + 6;
        let Some(body) = dir.get(data_at..data_at + size) else { break };
        match id {
            0x001A => name = Some(String::from_utf8_lossy(body).into_owned()),
            0x0031 if size == 4 => {
                if let Some(n) = name.take() {
                    out.push((n, u32::from_le_bytes([body[0], body[1], body[2], body[3]])));
                }
            }
            _ => {}
        }
        pos = data_at + size;
    }
    out
}

/// (path, byte offset, size) of the files on an ISO 9660 image, Joliet names when present.
pub fn iso_files(data: &[u8], max: usize) -> Vec<(String, u64, u64)> {
    const SECTOR: usize = 2048;
    let mut root: Option<(u32, u32, bool)> = None;
    for i in 16..64 {
        let at = i * SECTOR;
        let Some(d) = data.get(at..at + SECTOR) else { break };
        if &d[1..6] != b"CD001" {
            break;
        }
        let rec = |d: &[u8]| (u32::from_le_bytes([d[158], d[159], d[160], d[161]]), u32::from_le_bytes([d[166], d[167], d[168], d[169]]));
        match d[0] {
            1 if root.is_none() => {
                let (lba, len) = rec(d);
                root = Some((lba, len, false));
            }
            2 if matches!(&d[88..91], b"%/@" | b"%/C" | b"%/E") => {
                let (lba, len) = rec(d);
                root = Some((lba, len, true));
            }
            255 => break,
            _ => {}
        }
    }
    let Some((lba, len, joliet)) = root else { return Vec::new() };
    let mut out = Vec::new();
    let mut stack = vec![(String::new(), lba, len, 0u8)];
    let mut seen = std::collections::HashSet::new();
    while let Some((dir, lba, len, depth)) = stack.pop() {
        if depth > 8 || !seen.insert(lba) {
            continue;
        }
        let start = lba as usize * SECTOR;
        let end = start.saturating_add(len as usize).min(data.len());
        let mut p = start;
        while p < end && out.len() < max {
            let rl = usize::from(data[p]);
            if rl == 0 {
                p = (p / SECTOR + 1) * SECTOR;
                continue;
            }
            let Some(r) = data.get(p..p + rl) else { break };
            p += rl;
            if r.len() < 34 {
                continue;
            }
            let nl = usize::from(r[32]);
            let Some(raw) = r.get(33..33 + nl) else { continue };
            if raw == [0] || raw == [1] {
                continue;
            }
            let mut name = if joliet {
                let u: Vec<u16> = raw.as_chunks::<2>().0.iter().map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
                String::from_utf16_lossy(&u)
            } else {
                String::from_utf8_lossy(raw).into_owned()
            };
            if let Some(i) = name.find(';') {
                name.truncate(i);
            }
            let name = name.trim_end_matches('.').to_string();
            let extent = u32::from_le_bytes([r[2], r[3], r[4], r[5]]);
            let size = u32::from_le_bytes([r[10], r[11], r[12], r[13]]);
            let path = if dir.is_empty() { name } else { format!("{dir}/{name}") };
            if r[25] & 2 != 0 {
                stack.push((path, extent, size, depth + 1));
            } else {
                out.push((path, extent as u64 * SECTOR as u64, u64::from(size)));
            }
        }
    }
    out
}

/// (offset, size) of each file embedded in a OneNote section.
pub fn onenote_files(data: &[u8]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(found) = find(&data[i..], &ONENOTE_FILE_DATA) {
        let at = i + found;
        i = at + 16;
        let Some(len) = data.get(at + 16..at + 24).map(|b| u64::from_le_bytes(b.try_into().unwrap_or([0; 8])) as usize) else { break };
        let start = at + 36;
        if len > 0 && start.checked_add(len).is_some_and(|e| e <= data.len()) {
            out.push((start, len));
            i = start + len;
        }
        if out.len() >= 500 {
            break;
        }
    }
    out
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::io::Write;

    use super::*;

    pub fn zip_of(files: &[(&str, &[u8])], method: zip::CompressionMethod) -> Vec<u8> {
        let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (name, data) in files {
            w.start_file(*name, zip::write::SimpleFileOptions::default().compression_method(method)).unwrap();
            w.write_all(data).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    fn collect(name: &str, data: &[u8], limits: Limits) -> (Summary, Vec<(String, Vec<u8>)>) {
        let mut seen = Vec::new();
        let s = unpack(name, data, limits, &mut |p, d| seen.push((p.to_string(), d.to_vec())));
        (s, seen)
    }

    #[test]
    fn zip_members_nested_and_risky() {
        let inner = zip_of(&[("payload.js", b"WScript.Shell")], zip::CompressionMethod::Stored);
        let outer = zip_of(&[("readme.txt", b"hi"), ("inner.zip", &inner)], zip::CompressionMethod::Deflated);
        let (s, seen) = collect("a.zip", &outer, Limits::default());
        assert_eq!(s.kind, Some(Kind::Zip));
        let names: Vec<&str> = seen.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["a.zip/readme.txt", "a.zip/inner.zip", "a.zip/inner.zip/payload.js"]);
        assert_eq!(seen[2].1, b"WScript.Shell");
        assert_eq!(s.risky, ["a.zip/inner.zip/payload.js"]);
        assert!(!s.bomb);

        // Depth limit: only the outer level.
        let (s, seen) = collect("a.zip", &outer, Limits { max_depth: 1, ..Limits::default() });
        assert_eq!(seen.len(), 2);
        assert!(s.notes.iter().any(|n| n.contains("nested")), "{:?}", s.notes);
    }

    #[test]
    fn bomb_and_size_limits() {
        let zeros = vec![0u8; 20 * 1024 * 1024];
        let bomb = zip_of(&[("zeros.bin", &zeros)], zip::CompressionMethod::Deflated);
        assert!(bomb.len() < 200 * 1024, "deflates to {} bytes", bomb.len());
        let (s, seen) = collect("bomb.zip", &bomb, Limits::default());
        assert!(s.bomb, "{:?}", s.notes);
        assert!(seen.is_empty(), "a bomb member is never decompressed");

        let files: Vec<(String, Vec<u8>)> = (0..10).map(|i| (format!("f{i}.txt"), vec![b'x'; 1000])).collect();
        let refs: Vec<(&str, &[u8])> = files.iter().map(|(n, d)| (n.as_str(), d.as_slice())).collect();
        let many = zip_of(&refs, zip::CompressionMethod::Stored);
        let (s, seen) = collect("m.zip", &many, Limits { max_members: 3, ..Limits::default() });
        assert_eq!(seen.len(), 3);
        assert!(!s.notes.is_empty());
        let (_, seen) = collect("m.zip", &many, Limits { max_member_size: 500, ..Limits::default() });
        assert!(seen.is_empty());
        let (s, seen) = collect("m.zip", &many, Limits { max_total: 2500, ..Limits::default() });
        assert_eq!(seen.len(), 2);
        assert!(s.notes.iter().any(|n| n.contains("unpacked")));
    }

    #[test]
    fn sevenz_members() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("run.lnk"), b"L\0\0\0 shortcut").unwrap();
        let out = dir.path().join("a.7z");
        sevenz_rust2::compress_to_path(dir.path().join("run.lnk"), &out).unwrap();
        let data = std::fs::read(&out).unwrap();
        let (s, seen) = collect("a.7z", &data, Limits::default());
        assert_eq!(s.kind, Some(Kind::SevenZ));
        assert!(Kind::SevenZ.bypasses_motw());
        assert_eq!(seen.len(), 1, "{:?}", s.notes);
        assert_eq!(seen[0].1, b"L\0\0\0 shortcut");
        assert_eq!(s.risky.len(), 1);
    }

    #[test]
    fn cab_members() {
        let mut builder = cab::CabinetBuilder::new();
        builder.add_folder(cab::CompressionType::MsZip).add_file("setup.vbs");
        let mut w = builder.build(Cursor::new(Vec::new())).unwrap();
        while let Some(mut f) = w.next_file().unwrap() {
            f.write_all(b"CreateObject(\"WScript.Shell\")").unwrap();
        }
        let data = w.finish().unwrap().into_inner();
        let (s, seen) = collect("x.cab", &data, Limits::default());
        assert_eq!(s.kind, Some(Kind::Cab));
        assert_eq!(seen, [("x.cab/setup.vbs".to_string(), b"CreateObject(\"WScript.Shell\")".to_vec())]);
    }

    /// Found by the archive_unpack fuzz target (the input is in its corpus as
    /// fuzz/corpus/archive_unpack/cab-folder-without-data-blocks): a file
    /// placed past its folder's (empty) data blocks made the cab crate panic.
    #[test]
    fn a_cabinet_that_panics_the_cab_crate_is_reported_damaged() {
        const CRASH: &[u8] = include_bytes!("../../../fuzz/corpus/archive_unpack/cab-folder-without-data-blocks");
        let (s, seen) = collect("x.cab", CRASH, Limits::default());
        assert_eq!(s.kind, Some(Kind::Cab));
        assert!(seen.is_empty());
        assert!(s.notes.iter().any(|n| n.contains("damaged cabinet")), "{:?}", s.notes);
    }

    /// A minimal ISO 9660 image: PVD at sector 16, terminator at 17, root
    /// directory at 18, one file at 19.
    pub fn iso_with(name: &str, content: &[u8]) -> Vec<u8> {
        const S: usize = 2048;
        let mut img = vec![0u8; 20 * S];
        let rec = |extent: u32, size: u32, flags: u8, name: &[u8]| {
            let len = 33 + name.len() + (name.len() + 1) % 2;
            let mut r = vec![0u8; len];
            r[0] = len as u8;
            r[2..6].copy_from_slice(&extent.to_le_bytes());
            r[10..14].copy_from_slice(&size.to_le_bytes());
            r[25] = flags;
            r[32] = name.len() as u8;
            r[33..33 + name.len()].copy_from_slice(name);
            r
        };
        let pvd = 16 * S;
        img[pvd] = 1;
        img[pvd + 1..pvd + 6].copy_from_slice(b"CD001");
        let root = rec(18, S as u32, 2, &[0]);
        img[pvd + 156..pvd + 156 + root.len()].copy_from_slice(&root);
        img[17 * S] = 255;
        img[17 * S + 1..17 * S + 6].copy_from_slice(b"CD001");
        let mut p = 18 * S;
        for r in [rec(18, S as u32, 2, &[0]), rec(18, S as u32, 2, &[1]), rec(19, content.len() as u32, 0, format!("{name};1").as_bytes())]
        {
            img[p..p + r.len()].copy_from_slice(&r);
            p += r.len();
        }
        img[19 * S..19 * S + content.len()].copy_from_slice(content);
        img
    }

    #[test]
    fn iso_members() {
        let img = iso_with("INVOICE.LNK", b"L\0\0\0lnk body");
        assert_eq!(detect(&img), Some(Kind::Iso));
        let (s, seen) = collect("a.iso", &img, Limits::default());
        assert_eq!(seen, [("a.iso/INVOICE.LNK".to_string(), b"L\0\0\0lnk body".to_vec())]);
        assert_eq!(s.risky, ["a.iso/INVOICE.LNK"]);
        assert!(Kind::Iso.bypasses_motw());
    }

    #[test]
    fn ole_streams_and_vba_source() {
        // A VBA project: dir stream naming module "Module1" at offset 0.
        let mut dir = Vec::new();
        let mut rec = |id: u16, body: &[u8]| {
            dir.extend_from_slice(&id.to_le_bytes());
            dir.extend_from_slice(&(body.len() as u32).to_le_bytes());
            dir.extend_from_slice(body);
        };
        rec(0x0019, b"Module1");
        rec(0x001A, b"Module1");
        rec(0x0031, &0u32.to_le_bytes());
        rec(0x002B, b"");
        let uncompressed_container = |raw: &[u8]| {
            // Signature 1, then one "uncompressed" chunk (flag bit clear) padded to 4096 bytes.
            let mut c = vec![1u8, 0xFF, 0x3F];
            let mut body = raw.to_vec();
            body.resize(4096, b' ');
            c.extend_from_slice(&body);
            c
        };
        let mut f = cfb::CompoundFile::create(Cursor::new(Vec::new())).unwrap();
        f.create_storage("/VBA").unwrap();
        f.create_stream("/VBA/dir").unwrap().write_all(&uncompressed_container(&dir)).unwrap();
        f.create_stream("/VBA/Module1")
            .unwrap()
            .write_all(&uncompressed_container(b"Sub AutoOpen()\r\nShell \"calc\"\r\nEnd Sub"))
            .unwrap();
        f.flush().unwrap();
        let data = f.into_inner().into_inner();
        let (s, seen) = collect("doc.bin", &data, Limits::default());
        assert_eq!(s.kind, Some(Kind::Ole));
        let vba = seen.iter().find(|(n, _)| n.ends_with("VBA/Module1.vba")).expect("module source");
        assert!(String::from_utf8_lossy(&vba.1).starts_with("Sub AutoOpen()"));
    }

    #[test]
    fn ovba_vectors() {
        // MS-OVBA 3.2.1: no compression possible.
        let lit = [
            0x01, 0x19, 0xB0, 0x00, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x00, 0x69, 0x6A, 0x6B, 0x6C, 0x6D, 0x6E, 0x6F, 0x70,
            0x00, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x2E,
        ];
        assert_eq!(ovba_decompress(&lit).unwrap(), b"abcdefghijklmnopqrstuv.");
        // "abc" then a copy token (offset 3, length 6).
        assert_eq!(ovba_decompress(&[0x01, 0x05, 0xB0, 0x08, b'a', b'b', b'c', 0x03, 0x20]).unwrap(), b"abcabcabc");
        assert_eq!(ovba_decompress(&[0x02, 0x00]), None);
        // A token pointing before the chunk stops safely.
        assert_eq!(ovba_decompress(&[0x01, 0x03, 0xB0, 0x01, 0x03, 0x20]).unwrap(), b"");
    }

    #[test]
    fn onenote_embedded_files() {
        let mut one = ONENOTE_MAGIC.to_vec();
        one.extend_from_slice(&[0u8; 64]);
        let payload = b"<script>new ActiveXObject('WScript.Shell')</script>";
        one.extend_from_slice(&ONENOTE_FILE_DATA);
        one.extend_from_slice(&(payload.len() as u64).to_le_bytes());
        one.extend_from_slice(&[0u8; 12]);
        one.extend_from_slice(payload);
        one.extend_from_slice(&[0u8; 8]);
        let (s, seen) = collect("notes.one", &one, Limits::default());
        assert_eq!(s.kind, Some(Kind::OneNote));
        assert_eq!(seen, [("notes.one/embedded-1".to_string(), payload.to_vec())]);
    }

    #[test]
    fn disk_images_are_recognised_not_unpacked() {
        let mut vhd = vec![0u8; 4096];
        let n = vhd.len();
        vhd[n - 512..n - 504].copy_from_slice(b"conectix");
        let (s, seen) = collect("x.vhd", &vhd, Limits::default());
        assert_eq!(s.kind, Some(Kind::Vhd));
        assert!(seen.is_empty());
        assert!(s.notes[0].contains("not unpacked"));
        assert_eq!(detect(b"vhdxfile...."), Some(Kind::Vhdx));
        assert_eq!(detect(b"plain text"), None);
        assert!(is_risky_name("a/b/Invoice.PDF.lnk") && !is_risky_name("photo.jpg"));
    }
}
