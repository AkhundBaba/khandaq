//! `sw.ai.models`: model files in the known caches (Hugging Face, Ollama,
//! LM Studio, ComfyUI, Automatic1111, `~/models`), per user. Safetensors and
//! GGUF hold only numbers and are counted. Pickle-based files (`.pkl`, `.pt`,
//! `.pth`, `.bin`, `.ckpt`) can run code when loaded: their opcode streams are
//! read ([`crate::pickle`]) and the ones importing code-running modules are
//! flagged. Nothing is loaded or run; reads are capped per file, per folder
//! and in time.

use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use khandaq_core::{Check, CheckContext, CheckError, CheckMeta, Domain, Finding, Severity, Targets};

use crate::catalogue::{Catalogue, Models, expand};
use crate::pickle::{self, End, Format};
use crate::scan::{self, Owner, User};
use khandaq_core::safe::userfile::Kind;

/// Bytes of one pickle read (a model's pickle is its structure, not its weights: KB to a few MB).
const MAX_PICKLE: u64 = 64 * 1024 * 1024;
/// Folder levels walked below a cache folder (Hugging Face: models--x/snapshots/<rev>/sub/file).
const MAX_DEPTH: usize = 8;
/// Entries looked at per cache folder.
const MAX_ENTRIES: usize = 100_000;
/// `data.pkl` members read from one zip.
const MAX_MEMBERS: usize = 4;
/// The whole check, every user. Checked between files: the work on one file is linear in
/// [`MAX_PICKLE`] (see `pickle.rs`), so one file cannot run long.
const TIME_BUDGET: Duration = Duration::from_secs(120);
/// Imports listed in evidence, each cut to [`SHOWN_CHARS`] characters.
const SHOWN_IMPORTS: usize = 10;
const SHOWN_CHARS: usize = 80;

/// An import name shortened for the report, keeping its end (the part that names the function).
fn short(g: &str) -> String {
    let n = g.chars().count();
    if n <= SHOWN_CHARS { g.to_string() } else { format!("…{}", g.chars().skip(n - (SHOWN_CHARS - 1)).collect::<String>()) }
}

/// What one model file turned out to be.
#[derive(Debug, Clone, PartialEq)]
pub enum Verdict {
    /// Safetensors or GGUF.
    Safe,
    /// A pickle whose imports are all harmless.
    Clean,
    /// Imports from the catalogue's `dangerous` list.
    Dangerous(Vec<String>),
    /// Imports whose module or name is computed.
    Dynamic(usize),
    /// Too big, cut short, not a valid pickle, or not readable.
    NotChecked,
    /// Not a model file after all (raw weights in a `.bin`).
    NotModel,
}

/// The verdict for a pickle stream.
pub fn judge(data: &[u8], list: &[String]) -> Verdict {
    let got = pickle::imports(data);
    let bad: Vec<String> = pickle::dangerous(&got.globals, list).into_iter().map(str::to_string).collect();
    // A dangerous import seen before the stream ends counts even if the rest cannot be read.
    if !bad.is_empty() {
        return Verdict::Dangerous(bad);
    }
    if got.unresolved > 0 {
        return Verdict::Dynamic(got.unresolved);
    }
    if got.end == End::Done { Verdict::Clean } else { Verdict::NotChecked }
}

/// Reads at most `cap` bytes.
fn read_capped(r: impl Read, cap: u64) -> Option<Vec<u8>> {
    let mut buf = Vec::new();
    r.take(cap).read_to_end(&mut buf).ok()?;
    Some(buf)
}

/// Judges one opened file; `ext` is its extension, lowercase (empty for a sniffed blob).
pub fn judge_file(mut f: impl Read + Seek, ext: &str, models: &Models) -> Verdict {
    let mut head = [0u8; 16];
    let n = match f.read(&mut head) {
        Ok(n) => n,
        Err(_) => return Verdict::NotChecked,
    };
    let fmt = pickle::sniff(&head[..n]);
    if f.seek(SeekFrom::Start(0)).is_err() {
        return Verdict::NotChecked;
    }
    match fmt {
        Format::Safetensors | Format::Gguf => Verdict::Safe,
        Format::Zip => judge_zip(f, &models.dangerous),
        // A legacy torch file bigger than the cap still ends its pickles early; `judge` says if they did.
        Format::Pickle => read_capped(&mut f, MAX_PICKLE).map_or(Verdict::NotChecked, |d| judge(&d, &models.dangerous)),
        // Protocol 0 and 1 pickles have no header; only files named as pickles are tried.
        Format::Other if ["pkl", "pickle"].contains(&ext) => match read_capped(&mut f, MAX_PICKLE) {
            Some(d) => match judge(&d, &models.dangerous) {
                Verdict::NotChecked => Verdict::NotModel,
                v => v,
            },
            None => Verdict::NotChecked,
        },
        Format::Other => Verdict::NotModel,
    }
}

/// Zip central directories bigger than this are not loaded (a torch file has a few hundred entries).
const MAX_ZIP_ENTRIES: u64 = 10_000;
const MAX_ZIP_DIRECTORY: u64 = 16 * 1024 * 1024;

fn le(b: &[u8]) -> u64 {
    b.iter().rev().fold(0, |acc, &x| (acc << 8) | u64::from(x))
}

/// Whether the zip's central directory is small enough to load: read from
/// the end-of-central-directory record (and its zip64 form) before
/// `ZipArchive::new`, which keeps every entry in memory.
fn small_directory(f: &mut (impl Read + Seek)) -> bool {
    let Ok(len) = f.seek(SeekFrom::End(0)) else { return false };
    let tail_len = len.min(22 + 65_535);
    if f.seek(SeekFrom::Start(len - tail_len)).is_err() {
        return false;
    }
    let Some(tail) = read_capped(&mut *f, tail_len) else { return false };
    let Some(eocd) = tail.windows(4).rposition(|w| w == b"PK\x05\x06").filter(|&i| i + 22 <= tail.len()) else { return false };
    let (mut entries, mut size) = (le(&tail[eocd + 10..eocd + 12]), le(&tail[eocd + 12..eocd + 16]));
    if entries == 0xFFFF || size == 0xFFFF_FFFF || le(&tail[eocd + 16..eocd + 20]) == 0xFFFF_FFFF {
        // Zip64: the locator 20 bytes before points at the zip64 record.
        let Some(loc) = eocd.checked_sub(20).filter(|&l| &tail[l..l + 4] == b"PK\x06\x07") else { return false };
        let mut rec = [0u8; 56];
        if f.seek(SeekFrom::Start(le(&tail[loc + 8..loc + 16]))).is_err() || f.read_exact(&mut rec).is_err() || &rec[..4] != b"PK\x06\x06" {
            return false;
        }
        (entries, size) = (le(&rec[32..40]), le(&rec[40..48]));
    }
    entries <= MAX_ZIP_ENTRIES && size <= MAX_ZIP_DIRECTORY && f.seek(SeekFrom::Start(0)).is_ok()
}

/// A PyTorch zip: only its `data.pkl` members are read. `torch.load` reads the
/// one in the first record's folder, so that one goes first; a real file has
/// exactly one, and past [`MAX_MEMBERS`] the rest is not checked.
fn judge_zip(mut f: impl Read + Seek, list: &[String]) -> Verdict {
    if !small_directory(&mut f) {
        return Verdict::NotChecked;
    }
    let Ok(mut zip) = zip::ZipArchive::new(f) else { return Verdict::NotChecked };
    let mut names: Vec<String> =
        zip.file_names().filter_map(Result::ok).filter(|n| n == "data.pkl" || n.ends_with("/data.pkl")).map(|n| n.into_owned()).collect();
    if names.is_empty() {
        return Verdict::NotModel;
    }
    let first = zip.name_for_index(0).and_then(Result::ok).map(|n| n.split_once('/').map_or(String::new(), |(d, _)| format!("{d}/")));
    if let Some(i) = first.and_then(|d| names.iter().position(|n| *n == format!("{d}data.pkl"))) {
        let main = names.remove(i);
        names.insert(0, main);
    }
    let unread = names.len() > MAX_MEMBERS;
    names.truncate(MAX_MEMBERS);
    let mut verdict = Verdict::Clean;
    for name in names {
        let v = match zip.by_name(&name) {
            Ok(m) if m.size() <= MAX_PICKLE => read_capped(m, MAX_PICKLE).map_or(Verdict::NotChecked, |d| judge(&d, list)),
            _ => Verdict::NotChecked,
        };
        verdict = match (verdict, v) {
            (Verdict::Dangerous(mut a), Verdict::Dangerous(b)) => {
                a.extend(b.into_iter().filter(|x| !a.contains(x)).collect::<Vec<_>>());
                Verdict::Dangerous(a)
            }
            (d @ Verdict::Dangerous(_), _) | (_, d @ Verdict::Dangerous(_)) => d,
            (d @ Verdict::Dynamic(_), _) | (_, d @ Verdict::Dynamic(_)) => d,
            (Verdict::NotChecked, _) | (_, Verdict::NotChecked) => Verdict::NotChecked,
            (a, _) => a,
        };
    }
    match verdict {
        Verdict::Clean if unread => Verdict::NotChecked,
        v => v,
    }
}

/// Model files of one user.
#[derive(Debug, Default)]
pub struct Tally {
    pub user: String,
    pub folders: Vec<PathBuf>,
    pub safe: usize,
    pub clean: usize,
    pub not_checked: usize,
    pub flagged: Vec<(PathBuf, Verdict)>,
    pub out_of_time: bool,
}

impl Tally {
    fn total(&self) -> usize {
        self.safe + self.clean + self.not_checked + self.flagged.len()
    }
}

/// Walks the user's model caches. Folders are listed only when [`scan::dir_checked`]
/// allows them, entries are never followed, files open through [`scan::open_checked`].
fn tally(cat: &Catalogue, user: &User, owner: &Owner, deadline: Instant) -> Tally {
    let env = scan::env_for(user);
    let m = &cat.models;
    let mut t = Tally { user: user.name.clone(), ..Default::default() };
    for root in m.dirs.iter().filter(|d| scan::mine(d, user)).filter_map(|d| expand(d, &env)) {
        if !scan::dir_checked(&root, owner) {
            continue;
        }
        t.folders.push(root.clone());
        let mut stack = vec![(root, 0)];
        let mut seen = 0;
        'walk: while let Some((dir, depth)) = stack.pop() {
            for (name, kind) in khandaq_core::safe::userfile::list(&dir).unwrap_or_default() {
                seen += 1;
                if seen > MAX_ENTRIES {
                    break 'walk;
                }
                if Instant::now() > deadline {
                    t.out_of_time = true;
                    return t;
                }
                let path = dir.join(&name);
                if kind == Kind::Dir && depth < MAX_DEPTH && !name.to_string_lossy().starts_with('.') {
                    stack.push((path, depth + 1));
                    continue;
                }
                if kind != Kind::File {
                    continue;
                }
                let ext = path.extension().map(|x| x.to_string_lossy().to_lowercase()).unwrap_or_default();
                let sniff =
                    ext.is_empty() && dir.file_name().is_some_and(|n| m.sniff_dirs.iter().any(|s| n.eq_ignore_ascii_case(s.as_str())));
                if m.safe_ext.contains(&ext) {
                    t.safe += 1;
                    continue;
                }
                if !sniff && !m.pickle_ext.contains(&ext) {
                    continue;
                }
                let verdict = match scan::open_checked(&path, owner) {
                    Ok(f) => judge_file(f, &ext, m),
                    Err(_) => Verdict::NotChecked,
                };
                match verdict {
                    Verdict::Safe => t.safe += 1,
                    Verdict::Clean => t.clean += 1,
                    Verdict::NotChecked => t.not_checked += 1,
                    Verdict::NotModel => {}
                    v => t.flagged.push((path, v)),
                }
            }
        }
    }
    t
}

pub struct AiModels {
    meta: CheckMeta,
}

impl AiModels {
    pub fn new() -> Self {
        Self {
            meta: CheckMeta {
                id: "sw.ai.models",
                title: "AI model files",
                domain: Domain::Software,
                targets: Targets::EVERYWHERE,
                severity: Severity::High,
                description: "Counts AI model files in the usual model folders and reads pickle-based ones, without loading them, for code that would run when a program opens them.",
                requires_admin: false,
                interval: Duration::from_secs(24 * 60 * 60),
            },
        }
    }

    fn findings(&self, tallies: &[Tally]) -> Vec<Finding> {
        let mut out = Vec::new();
        for t in tallies.iter().filter(|t| t.total() > 0 || t.out_of_time) {
            let user = t.user.as_str();
            let n = t.total().to_string();
            let mut f =
                self.meta.pass(format!("{user}: {n} AI model file(s)")).key("sum.sw.ai.models.listed", &[("user", user), ("n", &n)]);
            f.severity = Severity::Info;
            f = f
                .evidence("safe formats (safetensors, GGUF)", t.safe)
                .evidence("pickle files checked", t.clean + t.flagged.len())
                .evidence("not checked (too big or unreadable)", t.not_checked);
            if t.out_of_time {
                f = f.evidence("stopped", "time limit reached; some files were not looked at");
            }
            for (i, d) in t.folders.iter().enumerate() {
                f = f.evidence(format!("folder #{}", i + 1), d.display());
            }
            out.push(f);
            for (path, v) in &t.flagged {
                let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                let mut f = match v {
                    Verdict::Dangerous(imports) => {
                        // Names are matched whole and only shortened here, for display.
                        let mut shown: Vec<String> = imports.iter().take(SHOWN_IMPORTS).map(|g| short(g)).collect();
                        let more = format!("+{}", imports.len().saturating_sub(SHOWN_IMPORTS));
                        if imports.len() > SHOWN_IMPORTS {
                            shown.push(more);
                        }
                        let mut f = self
                            .meta
                            .fail(format!("{user}: model file {name} would run code when loaded"))
                            .key("sum.sw.ai.models.dangerous", &[("file", &name), ("user", user)])
                            .evidence("imports", shown.join(", "));
                        f.severity = Severity::High;
                        f
                    }
                    Verdict::Dynamic(k) => {
                        let mut f = self
                            .meta
                            .warn(format!("{user}: model file {name} builds the names of what it imports"))
                            .key("sum.sw.ai.models.dynamic", &[("file", &name), ("user", user)])
                            .evidence("computed imports", k);
                        f.severity = Severity::Medium;
                        f
                    }
                    _ => continue,
                };
                f = f.evidence("file", path.display());
                out.push(f);
            }
        }
        if out.is_empty() {
            return vec![self.meta.pass("No AI model files found").key("sum.sw.ai.models.none", &[])];
        }
        out
    }
}

impl Default for AiModels {
    fn default() -> Self {
        Self::new()
    }
}

impl Check for AiModels {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    fn run(&self, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let deadline = Instant::now() + TIME_BUDGET;
        let cat = scan::catalogue();
        let tallies: Vec<Tally> =
            scan::users().iter().filter(|u| u.home.is_some()).map(|u| tally(cat, u, &scan::owner_of(u), deadline)).collect();
        // Profiles reached through a link are said to be unchecked, never a silent pass.
        Ok(khandaq_core::safe::userfile::report_linked(&self.meta, self.findings(&tallies)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_core::Status;
    use std::fs;
    use std::io::{Cursor, Write};

    fn models() -> Models {
        crate::catalogue::choose(None).models
    }

    /// `pickle.dumps` of an object reducing to `subprocess.Popen(("id",))`, protocol 2, by hand.
    fn evil() -> Vec<u8> {
        let mut p = vec![0x80, 2];
        p.extend_from_slice(b"csubprocess\nPopen\nq\x00X\x02\x00\x00\x00idq\x01\x85q\x02Rq\x03.");
        p
    }

    fn harmless() -> Vec<u8> {
        let mut p = vec![0x80, 2];
        p.extend_from_slice(b"ccollections\nOrderedDict\nq\x00)Rq\x01.");
        p
    }

    /// A zip like `torch.save` writes: `<name>/data.pkl` plus a tensor record.
    fn torch_zip(pkl: &[u8], deflate: bool) -> Vec<u8> {
        let mut buf = Cursor::new(Vec::new());
        let mut z = zip::ZipWriter::new(&mut buf);
        let method = if deflate { zip::CompressionMethod::Deflated } else { zip::CompressionMethod::Stored };
        let opts = zip::write::SimpleFileOptions::default().compression_method(method);
        z.start_file("model/data.pkl", opts).unwrap();
        z.write_all(pkl).unwrap();
        z.start_file("model/data/0", opts).unwrap();
        z.write_all(&[0u8; 64]).unwrap();
        z.finish().unwrap();
        buf.into_inner()
    }

    #[test]
    fn judges_each_format() {
        let m = models();
        assert_eq!(judge_file(Cursor::new(evil()), "pt", &m), Verdict::Dangerous(vec!["subprocess.Popen".into()]));
        assert_eq!(judge_file(Cursor::new(harmless()), "bin", &m), Verdict::Clean);
        assert_eq!(judge_file(Cursor::new(torch_zip(&evil(), false)), "pt", &m), Verdict::Dangerous(vec!["subprocess.Popen".into()]));
        assert_eq!(judge_file(Cursor::new(torch_zip(&evil(), true)), "pth", &m), Verdict::Dangerous(vec!["subprocess.Popen".into()]));
        assert_eq!(judge_file(Cursor::new(torch_zip(&harmless(), false)), "bin", &m), Verdict::Clean);
        let mut st = 16u64.to_le_bytes().to_vec();
        st.extend_from_slice(b"{\"a\":1}         ");
        assert_eq!(judge_file(Cursor::new(st), "", &m), Verdict::Safe);
        assert_eq!(judge_file(Cursor::new(b"GGUF\x03\x00\x00\x00".to_vec()), "", &m), Verdict::Safe);
        // Raw weights in a .bin and a broken pickle header.
        assert_eq!(judge_file(Cursor::new(vec![7u8; 32]), "bin", &m), Verdict::NotModel);
        assert_eq!(judge_file(Cursor::new(vec![0x80, 2, 0xff]), "pkl", &m), Verdict::NotChecked);
        // Protocol 0 in a .pkl file.
        assert_eq!(judge_file(Cursor::new(b"cos\nsystem\n(S'id'\ntR.".to_vec()), "pkl", &m), Verdict::Dangerous(vec!["os.system".into()]));
        // A zip without data.pkl is not a PyTorch file.
        let mut buf = Cursor::new(Vec::new());
        let mut z = zip::ZipWriter::new(&mut buf);
        z.start_file("readme.txt", zip::write::SimpleFileOptions::default()).unwrap();
        z.finish().unwrap();
        assert_eq!(judge_file(Cursor::new(buf.into_inner()), "bin", &m), Verdict::NotModel);
        // A computed import.
        assert_eq!(judge(&[0x80, 4, b'N', b'N', 0x93, b'.'], &m.dangerous), Verdict::Dynamic(1));
    }

    /// A decoy: the loaded pickle (first record's folder) comes after four harmless `data.pkl`s.
    #[test]
    fn a_zip_decoy_does_not_hide_the_loaded_pickle() {
        let m = models();
        let build = |extra: usize| {
            let mut buf = Cursor::new(Vec::new());
            let mut z = zip::ZipWriter::new(&mut buf);
            let opts = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
            z.start_file("evil/version", opts).unwrap();
            z.write_all(b"3\n").unwrap();
            for d in ["a", "b", "c", "d", "e", "f"].iter().take(extra) {
                z.start_file(format!("{d}/data.pkl"), opts).unwrap();
                z.write_all(&harmless()).unwrap();
            }
            z.start_file("evil/data.pkl", opts).unwrap();
            z.write_all(&evil()).unwrap();
            z.finish().unwrap();
            buf.into_inner()
        };
        assert_eq!(judge_file(Cursor::new(build(4)), "pt", &m), Verdict::Dangerous(vec!["subprocess.Popen".into()]));
        assert_eq!(judge_file(Cursor::new(build(6)), "pt", &m), Verdict::Dangerous(vec!["subprocess.Popen".into()]));
        // Harmless pickles past the cap: not called clean.
        let mut buf = Cursor::new(Vec::new());
        let mut z = zip::ZipWriter::new(&mut buf);
        for d in ["a", "b", "c", "d", "e"] {
            z.start_file(format!("{d}/data.pkl"), zip::write::SimpleFileOptions::default()).unwrap();
            z.write_all(&harmless()).unwrap();
        }
        z.finish().unwrap();
        assert_eq!(judge_file(Cursor::new(buf.into_inner()), "pt", &m), Verdict::NotChecked);
    }

    #[test]
    fn a_huge_zip_directory_is_not_loaded() {
        // An end record claiming 20,000 entries, then a zip64 one claiming a 1 GB directory.
        let mut z = b"PK\x03\x04".to_vec();
        z.extend_from_slice(b"PK\x05\x06\0\0\0\0");
        z.extend_from_slice(&20_000u16.to_le_bytes());
        z.extend_from_slice(&20_000u16.to_le_bytes());
        z.extend_from_slice(&[0u8; 10]);
        assert!(!small_directory(&mut Cursor::new(z.clone())));
        assert_eq!(judge_file(Cursor::new(z), "pt", &models()), Verdict::NotChecked);
        let mut z64 = b"PK\x03\x04".to_vec();
        let rec = z64.len() as u64;
        z64.extend_from_slice(b"PK\x06\x06");
        z64.extend_from_slice(&[0u8; 28]);
        z64.extend_from_slice(&5u64.to_le_bytes());
        z64.extend_from_slice(&(1u64 << 30).to_le_bytes());
        z64.extend_from_slice(&[0u8; 8]);
        z64.extend_from_slice(b"PK\x06\x07\0\0\0\0");
        z64.extend_from_slice(&rec.to_le_bytes());
        z64.extend_from_slice(&[0u8; 4]);
        z64.extend_from_slice(b"PK\x05\x06\0\0\0\0\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\0\0");
        assert!(!small_directory(&mut Cursor::new(z64)));
        assert!(small_directory(&mut Cursor::new(torch_zip(&harmless(), false))));
    }

    #[test]
    fn long_imports_are_shortened_for_display_only() {
        let long = format!("torch.{}os.system", "nn.modules.module.torch.".repeat(4));
        let shown = short(&long);
        assert!(shown.chars().count() <= SHOWN_CHARS && shown.ends_with(".os.system"));
        assert_eq!(short("os.system"), "os.system");
        let c = AiModels::new();
        let t =
            Tally { user: "alice".into(), flagged: vec![(PathBuf::from("/m/x.pt"), Verdict::Dangerous(vec![long]))], ..Default::default() };
        assert!(c.findings(&[t])[1].evidence["imports"].ends_with(".os.system"));
    }

    #[test]
    fn findings_count_and_flag() {
        let c = AiModels::new();
        let t = Tally {
            user: "alice".into(),
            folders: vec![PathBuf::from("/home/alice/.cache/huggingface/hub")],
            safe: 3,
            clean: 1,
            not_checked: 1,
            flagged: vec![
                (PathBuf::from("/home/alice/models/evil.pt"), Verdict::Dangerous(vec!["os.system".into()])),
                (PathBuf::from("/home/alice/models/odd.pkl"), Verdict::Dynamic(2)),
            ],
            out_of_time: false,
        };
        let out = c.findings(&[t]);
        assert_eq!(out.len(), 3);
        assert_eq!((out[0].status, out[0].severity), (Status::Pass, Severity::Info));
        assert_eq!(out[0].evidence["safe formats (safetensors, GGUF)"], "3");
        assert_eq!(out[0].evidence["pickle files checked"], "3");
        assert_eq!((out[1].status, out[1].severity), (Status::Fail, Severity::High));
        assert_eq!(out[1].evidence["imports"], "os.system");
        assert_eq!(out[1].evidence["file"], "/home/alice/models/evil.pt");
        assert_eq!((out[2].status, out[2].severity), (Status::Warn, Severity::Medium));
        assert_eq!(c.findings(&[Tally::default()])[0].summary_key.as_ref().unwrap().key, "sum.sw.ai.models.none");
    }

    #[test]
    fn walks_a_users_model_folder() {
        let home = std::env::temp_dir().join(format!("khandaq-ai-models-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        let blobs = home.join(".cache/huggingface/hub/models--org--name/blobs");
        fs::create_dir_all(&blobs).unwrap();
        fs::create_dir_all(home.join("models/sd")).unwrap();
        fs::write(blobs.join("aaaa"), torch_zip(&evil(), false)).unwrap();
        fs::write(blobs.join("bbbb"), b"GGUF\x03\x00\x00\x00").unwrap();
        fs::write(home.join("models/sd/x.safetensors"), b"").unwrap();
        fs::write(home.join("models/sd/old.ckpt"), harmless()).unwrap();
        fs::write(home.join("models/sd/notes.txt"), b"hello").unwrap();
        let user = User { name: "alice".into(), home: Some(home.clone()) };
        let owner = scan::tests::me(&blobs.join("aaaa"));
        let cat = crate::catalogue::choose(None);
        let t = tally(&cat, &user, &owner, Instant::now() + Duration::from_secs(60));
        assert_eq!((t.safe, t.clean, t.not_checked), (2, 1, 0));
        assert_eq!(t.flagged.len(), 1);
        assert!(t.flagged[0].0.ends_with("aaaa"));
        assert_eq!(t.folders.len(), 2);
        // Out of time: stops and says so.
        assert!(tally(&cat, &user, &owner, Instant::now() - Duration::from_secs(1)).out_of_time);
        assert_eq!(tally(&cat, &user, &Owner::Unknown, Instant::now() + Duration::from_secs(60)).total(), 0);
        fs::remove_dir_all(&home).unwrap();
    }
}
