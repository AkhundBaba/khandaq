//! Real-time ETW consumer (Windows), written against the `windows` crate
//! directly (no extra dependency). One trace session, "Al-Khandaq
//! Behaviour", with four manifest providers:
//!
//! | Provider | Keywords | Events used |
//! |----------|----------|-------------|
//! | Microsoft-Windows-Kernel-Process | PROCESS (0x10) | 1 start, 2 stop |
//! | Microsoft-Windows-Kernel-File | FILENAME, WRITE, DELETE_PATH, RENAME_SETLINK_PATH, CREATE_NEW_FILE | 10/11 name create/delete, 16 write, 26 delete, 27 rename, 30 new file |
//! | Microsoft-Windows-DNS-Client | all | 3008 query completed |
//! | Microsoft-Windows-Kernel-Network | IPV4, IPV6 (event-id filter 12, 28) | TCP connect |
//!
//! Event payloads are decoded with TDH (`TdhGetEventInformation`), once per
//! (provider, id, version); later events reuse the layout. File writes are
//! filtered in the callback (system folders, the agent's own, pid 4) and
//! de-duplicated per (process, file) for two seconds before they reach the
//! engine, which keeps the cost at idle near zero. Kernel-Process does not
//! carry the command line; it is read from the new process right away
//! (short-lived processes may be gone: their rules then see no command line;
//! Sysmon does not have this gap).
//!
//! Needs administrator rights or the Performance Log Users group.

use std::collections::{HashMap, VecDeque};
use std::ffi::c_void;
use std::time::{Duration, Instant};

use khandaq_core::StopToken;
use windows::Win32::Foundation::{ERROR_ALREADY_EXISTS, ERROR_SUCCESS, WIN32_ERROR};
use windows::Win32::System::Diagnostics::Etw::{
    CONTROLTRACE_HANDLE, CloseTrace, ControlTraceW, ENABLE_TRACE_PARAMETERS, ENABLE_TRACE_PARAMETERS_VERSION_2,
    EVENT_CONTROL_CODE_CAPTURE_STATE, EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_FILTER_DESCRIPTOR, EVENT_FILTER_TYPE_EVENT_ID,
    EVENT_PROPERTY_INFO, EVENT_RECORD, EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE,
    EnableTraceEx2, OpenTraceW, PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME, ProcessTrace, StartTraceW, TRACE_EVENT_INFO,
    TdhGetEventInformation, WNODE_FLAG_TRACED_GUID,
};
use windows::core::{GUID, PCWSTR, PWSTR};

use super::Emitter;
use crate::behaviour::event::{Category, Event, Source};

pub const SESSION: &str = "Al-Khandaq Behaviour";

/// Raw events the callback received, per provider (process, file, dns,
/// network, other), and nanoseconds spent in it: for overhead reports.
pub static RAW: [std::sync::atomic::AtomicU64; 5] = [const { std::sync::atomic::AtomicU64::new(0) }; 5];
/// `KHANDAQ_ETW_DEBUG=<text>`: print Kernel-File events naming <text> (and writes to their keys).
static DEBUG_KEYS: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
pub static CALLBACK_NS: [std::sync::atomic::AtomicU64; 5] = [const { std::sync::atomic::AtomicU64::new(0) }; 5];

/// `process=.. file=.. dns=.. net=.. other=.. callback_ms=..`
pub fn counters() -> String {
    use std::sync::atomic::Ordering::Relaxed;
    let r: Vec<u64> = RAW.iter().map(|a| a.load(Relaxed)).collect();
    let ms: Vec<u64> = CALLBACK_NS.iter().map(|a| a.load(Relaxed) / 1_000_000).collect();
    format!(
        "process={} ({} ms) file={} ({} ms) dns={} ({} ms) net={} ({} ms) other={}",
        r[0], ms[0], r[1], ms[1], r[2], ms[2], r[3], ms[3], r[4]
    )
}

const KERNEL_PROCESS: GUID = GUID::from_u128(0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716);
const KERNEL_FILE: GUID = GUID::from_u128(0xedd08927_9cc4_4e65_b970_c2560fb5c289);
const DNS_CLIENT: GUID = GUID::from_u128(0x1c95126e_7eea_49a9_a3fe_a378b03ddb4d);
const KERNEL_NETWORK: GUID = GUID::from_u128(0x7dd42a49_5329_4832_8dfd_43d979153a88);

/// FILENAME, CREATE, WRITE, DELETE_PATH, RENAME_SETLINK_PATH, CREATE_NEW_FILE.
/// CREATE (event 12) names file objects: files whose name was cached before
/// the session started get no NameCreate, and a rename only reports the
/// new name (the old one comes later, in NameDelete).
const FILE_KEYWORDS: u64 = 0x10 | 0x80 | 0x200 | 0x400 | 0x800 | 0x1000;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

/// A decoded property value.
#[derive(Debug, Clone)]
enum Val {
    Str(String),
    U(u64),
    Bytes(Vec<u8>),
}

impl Val {
    fn u(&self) -> Option<u64> {
        match self {
            Val::U(v) => Some(*v),
            _ => None,
        }
    }
    fn s(&self) -> Option<&str> {
        match self {
            Val::Str(v) => Some(v),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
struct Prop {
    name: String,
    in_type: u16,
    out_type: u16,
    flags: i32,
    length: u16,
}

type Layout = Option<std::sync::Arc<Vec<Prop>>>;

/// Decodes one event's top-level properties with a cached TDH layout.
fn layout_of(rec: *const EVENT_RECORD) -> Layout {
    // SAFETY: two-call TDH pattern; the buffer is sized by the first call and
    // only read within its size; offsets come from TDH itself.
    unsafe {
        let mut size = 0u32;
        let r = TdhGetEventInformation(rec, None, None, &mut size);
        if r != 122 /* ERROR_INSUFFICIENT_BUFFER */ && r != 0 {
            return None;
        }
        let mut buf = vec![0u64; (size as usize).div_ceil(8)];
        let info = buf.as_mut_ptr().cast::<TRACE_EVENT_INFO>();
        if TdhGetEventInformation(rec, None, Some(info), &mut size) != 0 {
            return None;
        }
        let base = info.cast::<u8>();
        let count = (*info).TopLevelPropertyCount as usize;
        let props = std::ptr::addr_of!((*info).EventPropertyInfoArray).cast::<EVENT_PROPERTY_INFO>();
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let p = &*props.add(i);
            let name_ptr = base.add(p.NameOffset as usize).cast::<u16>();
            let mut n = 0;
            while *name_ptr.add(n) != 0 && n < 256 {
                n += 1;
            }
            let name = String::from_utf16_lossy(std::slice::from_raw_parts(name_ptr, n));
            out.push(Prop {
                name,
                in_type: p.Anonymous1.nonStructType.InType,
                out_type: p.Anonymous1.nonStructType.OutType,
                flags: p.Flags.0,
                length: p.Anonymous3.length,
            });
        }
        Some(std::sync::Arc::new(out))
    }
}

/// Walks the payload with `layout`. Stops at the first property it cannot size.
fn decode(layout: &[Prop], data: &[u8], ptr_size: usize) -> Vec<Val> {
    let mut out = Vec::with_capacity(layout.len());
    let mut off = 0usize;
    let rd = |o: usize, n: usize| data.get(o..o + n);
    for p in layout {
        if p.flags & 0x1 != 0 || p.flags & 0x4 != 0 {
            break; // struct or variable-count array
        }
        let (val, used) = match p.in_type {
            1 => {
                // UTF-16, NUL-terminated (or fixed length in chars).
                let mut end = off;
                while end + 1 < data.len() && !(data[end] == 0 && data[end + 1] == 0) {
                    end += 2;
                }
                let units: Vec<u16> = data[off..end.min(data.len())].as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
                (Val::Str(String::from_utf16_lossy(&units)), end + 2 - off)
            }
            2 => {
                let end = data[off.min(data.len())..].iter().position(|b| *b == 0).map_or(data.len(), |p| off + p);
                (Val::Str(String::from_utf8_lossy(&data[off.min(end)..end]).into_owned()), end + 1 - off)
            }
            3 | 4 => (Val::U(u64::from(*data.get(off).unwrap_or(&0))), 1),
            5 | 6 => match rd(off, 2) {
                Some(b) => (Val::U(u64::from(u16::from_le_bytes([b[0], b[1]]))), 2),
                None => break,
            },
            7 | 8 | 13 | 20 => match rd(off, 4) {
                Some(b) => (Val::U(u64::from(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))), 4),
                None => break,
            },
            9 | 10 | 17 | 21 => match rd(off, 8) {
                Some(b) => (Val::U(u64::from_le_bytes(b.try_into().unwrap_or([0; 8]))), 8),
                None => break,
            },
            16 => match rd(off, ptr_size) {
                Some(b) if ptr_size == 8 => (Val::U(u64::from_le_bytes(b.try_into().unwrap_or([0; 8]))), 8),
                Some(b) => (Val::U(u64::from(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))), 4),
                None => break,
            },
            15 => (Val::Bytes(rd(off, 16).map(<[u8]>::to_vec).unwrap_or_default()), 16),
            14 if p.flags & 0x2 == 0 && p.length > 0 => match rd(off, p.length as usize) {
                Some(b) => (Val::Bytes(b.to_vec()), p.length as usize),
                None => break,
            },
            19 => {
                // SID: 8-byte header + 4 per sub-authority.
                let subs = *data.get(off + 1).unwrap_or(&0) as usize;
                let n = 8 + 4 * subs;
                (Val::Bytes(rd(off, n).map(<[u8]>::to_vec).unwrap_or_default()), n)
            }
            _ => break,
        };
        let _ = p.out_type;
        out.push(val);
        off += used;
        if off > data.len() {
            break;
        }
    }
    out
}

/// Decoded values with the layout they follow; looked up by property name.
struct Props<'a> {
    layout: &'a [Prop],
    vals: Vec<Val>,
}

fn get<'a>(props: &'a Props<'_>, name: &str) -> Option<&'a Val> {
    let i = props.layout.iter().position(|p| p.name.eq_ignore_ascii_case(name))?;
    props.vals.get(i)
}

/// `\Device\HarddiskVolume3\Users\a` -> `C:\Users\a`.
pub struct DeviceMap(Vec<(String, String)>);

impl DeviceMap {
    pub fn load() -> Self {
        use windows::Win32::Storage::FileSystem::QueryDosDeviceW;
        let mut out = Vec::new();
        for letter in b'A'..=b'Z' {
            let drive = format!("{}:", letter as char);
            let mut buf = [0u16; 512];
            let w = wide(&drive);
            // SAFETY: buffer and NUL-terminated name live across the call.
            let n = unsafe { QueryDosDeviceW(PCWSTR(w.as_ptr()), Some(&mut buf)) } as usize;
            if n > 0 {
                let end = buf.iter().position(|c| *c == 0).unwrap_or(n);
                out.push((String::from_utf16_lossy(&buf[..end]), drive));
            }
        }
        // Longest device name first, so HarddiskVolume10 wins over HarddiskVolume1.
        out.sort_by_key(|(d, _)| std::cmp::Reverse(d.len()));
        Self(out)
    }

    pub fn to_dos(&self, nt: &str) -> String {
        for (dev, drive) in &self.0 {
            if let Some(rest) = nt.strip_prefix(dev.as_str())
                && (rest.is_empty() || rest.starts_with('\\'))
            {
                return format!("{drive}{rest}");
            }
        }
        nt.strip_prefix(r"\??\").unwrap_or(nt).to_string()
    }
}

fn starts_ci(s: &str, prefix: &str) -> bool {
    s.len() >= prefix.len() && s.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

/// [`ignored_path`] on a path in any case, allocating only when the cheap
/// prefix tests do not decide.
fn ignored(path: &str, own: &[String]) -> bool {
    const PREFIXES: &[&str] = &[r"c:\windows", r"c:\program files", r"c:\programdata\microsoft", r"c:\$", r"c:\system volume information"];
    if PREFIXES.iter().any(|p| starts_ci(path, p)) || path.as_bytes().get(1) != Some(&b':') {
        return true;
    }
    ignored_path(&path.to_lowercase(), own)
}

/// Paths whose writes never matter to the heuristics: the OS, installed
/// programs, the agent's own data. Lower-case, DOS form.
fn ignored_path(lower: &str, own: &[String]) -> bool {
    const PREFIXES: &[&str] = &[
        r"c:\windows\",
        r"c:\program files\",
        r"c:\program files (x86)\",
        r"c:\programdata\microsoft\",
        r"c:\$",
        r"c:\system volume information",
        r"c:\pagefile.sys",
        r"c:\swapfile.sys",
        r"c:\hiberfil.sys",
    ];
    if PREFIXES.iter().any(|p| lower.starts_with(p)) || !lower.as_bytes().get(1).is_some_and(|b| *b == b':') {
        return true;
    }
    if lower.contains(r"\appdata\local\microsoft\windows\")
        || lower.ends_with(".etl")
        || lower.contains(r"\appdata\local\packages\") && lower.contains(r"\ac\")
    {
        return true;
    }
    own.iter().any(|o| lower.starts_with(o.as_str()))
}

struct State {
    em: Emitter,
    layouts: HashMap<(u128, u16, u8), Layout>,
    devices: DeviceMap,
    /// FileKey -> DOS path.
    names: HashMap<u64, String>,
    name_order: VecDeque<u64>,
    /// FileObject -> DOS path, from Create.
    objects: HashMap<u64, String>,
    object_order: VecDeque<u64>,
    /// (pid, file key) -> last time a write was forwarded.
    recent: HashMap<(u32, u64), Instant>,
    recent_order: VecDeque<((u32, u64), Instant)>,
    own_dirs: Vec<String>,
    /// Opens of these paths become `file_access` events.
    watch: super::ReadWatch,
    own_pid: u32,
    process_events: bool,
    debug: Option<String>,
}

const MAX_NAMES: usize = 200_000;
const WRITE_DEDUP: Duration = Duration::from_secs(2);

impl State {
    /// Windows reuses a closed file's key and object address. A name we do not
    /// keep still ends the old one, or this file's writes would be reported
    /// under the path another program had there.
    fn remember_name(&mut self, key: u64, path: String) {
        if ignored(&path, &self.own_dirs) {
            self.names.remove(&key);
            return;
        }
        if self.names.insert(key, path).is_none() {
            self.name_order.push_back(key);
            if self.name_order.len() > MAX_NAMES
                && let Some(old) = self.name_order.pop_front()
            {
                self.names.remove(&old);
            }
        }
    }

    /// As [`State::remember_name`], for file objects.
    fn remember_object(&mut self, object: u64, path: String) {
        if ignored(&path, &self.own_dirs) {
            self.objects.remove(&object);
            return;
        }
        if self.objects.insert(object, path).is_none() {
            self.object_order.push_back(object);
            if self.object_order.len() > MAX_NAMES
                && let Some(old) = self.object_order.pop_front()
            {
                self.objects.remove(&old);
            }
        }
    }

    /// The path of a file event: by file key, else by file object.
    fn path_of(&self, props: &Props<'_>) -> Option<&String> {
        get(props, "FileKey")
            .and_then(Val::u)
            .and_then(|k| self.names.get(&k))
            .or_else(|| get(props, "FileObject").and_then(Val::u).and_then(|o| self.objects.get(&o)))
    }

    fn first_write(&mut self, pid: u32, file: u64) -> bool {
        let now = Instant::now();
        while self.recent_order.front().is_some_and(|(_, t)| now.duration_since(*t) > WRITE_DEDUP) {
            if let Some((k, t)) = self.recent_order.pop_front()
                && self.recent.get(&k) == Some(&t)
            {
                self.recent.remove(&k);
            }
        }
        let k = (pid, file);
        if self.recent.contains_key(&k) {
            return false;
        }
        self.recent.insert(k, now);
        self.recent_order.push_back((k, now));
        true
    }

    fn cmdline_of(&mut self, pid: u32) -> String {
        command_line(pid).unwrap_or_default()
    }

    fn on_event(&mut self, rec: &EVENT_RECORD) {
        let h = &rec.EventHeader;
        let provider = h.ProviderId;
        let id = h.EventDescriptor.Id;
        let pid = h.ProcessId;
        // Cheap filters before decoding.
        let wanted = match provider {
            KERNEL_PROCESS => self.process_events && (id == 1 || id == 2),
            KERNEL_FILE => matches!(id, 10 | 11 | 12 | 16 | 26 | 27 | 30 | 32),
            DNS_CLIENT => id == 3008,
            KERNEL_NETWORK => id == 12 || id == 28,
            _ => false,
        };
        if !wanted {
            return;
        }
        if provider == KERNEL_FILE && id == 16 && (pid == self.own_pid || pid <= 4) {
            return;
        }
        let key = (provider.to_u128(), id, h.EventDescriptor.Version);
        self.layouts.entry(key).or_insert_with(|| layout_of(rec));
        let Some(Some(layout)) = self.layouts.get(&key).cloned() else { return };
        let ptr_size = if h.Flags & 0x0010 != 0 { 4 } else { 8 }; // EVENT_HEADER_FLAG_32_BIT_HEADER
        // SAFETY: ETW guarantees UserData points at UserDataLength bytes for the callback's duration.
        let data = unsafe { std::slice::from_raw_parts(rec.UserData.cast::<u8>(), rec.UserDataLength as usize) };
        let props = Props { layout: &layout, vals: decode(&layout, data, ptr_size) };
        if let Some(needle) = &self.debug
            && provider == KERNEL_FILE
        {
            let text: Vec<String> = props.layout.iter().zip(&props.vals).map(|(p, v)| format!("{}={v:?}", p.name)).collect();
            if id == 16 || text.iter().any(|t| t.contains(needle.as_str())) {
                let line = format!("etw file id={id} pid={pid} {}", text.join(" "));
                if id != 16 || DEBUG_KEYS.lock().map(|k| k.iter().any(|x| line.contains(x))).unwrap_or(false) {
                    eprintln!("{line}");
                }
                if id != 16
                    && let Some(k) = get(&props, "FileKey").and_then(Val::u)
                    && let Ok(mut keys) = DEBUG_KEYS.lock()
                {
                    keys.push(format!("U({k})"));
                }
            }
        }
        match (provider, id) {
            (KERNEL_PROCESS, 1) => {
                let child = get(&props, "ProcessID").and_then(Val::u).unwrap_or(0) as u32;
                if child == 0 {
                    return;
                }
                let parent = get(&props, "ParentProcessID").and_then(Val::u).map(|v| v as u32).unwrap_or(pid);
                let image = get(&props, "ImageName").and_then(Val::s).map(|s| self.devices.to_dos(s)).unwrap_or_default();
                let cmd = self.cmdline_of(child);
                let e = Event::new(Category::ProcessCreation, Source::Etw, child)
                    .with("Image", image)
                    .with("CommandLine", cmd)
                    .with("ParentProcessId", parent.to_string());
                self.em.send(e);
            }
            (KERNEL_PROCESS, 2) => {
                let p = get(&props, "ProcessID").and_then(Val::u).unwrap_or(u64::from(pid)) as u32;
                self.em.send(Event::new(Category::ProcessTermination, Source::Etw, p));
            }
            // NameCreate, and FileRundown (names of files already open when the session started).
            (KERNEL_FILE, 10) | (KERNEL_FILE, 32) => {
                if let (Some(k), Some(name)) = (get(&props, "FileKey").and_then(Val::u), get(&props, "FileName").and_then(Val::s)) {
                    let dos = self.devices.to_dos(name);
                    self.remember_name(k, dos);
                }
            }
            (KERNEL_FILE, 12) => {
                if pid == self.own_pid || pid <= 4 {
                    return;
                }
                if let (Some(o), Some(name)) = (get(&props, "FileObject").and_then(Val::u), get(&props, "FileName").and_then(Val::s)) {
                    let dos = self.devices.to_dos(name);
                    if !self.watch.is_empty() && self.watch.hit(&dos) {
                        self.em.send(Event::new(Category::FileAccess, Source::Etw, pid).with("TargetFilename", dos.clone()));
                    }
                    self.remember_object(o, dos);
                }
            }
            (KERNEL_FILE, 11) => {
                if let Some(k) = get(&props, "FileKey").and_then(Val::u) {
                    self.names.remove(&k);
                }
            }
            (KERNEL_FILE, 16) => {
                let Some(k) = get(&props, "FileKey").and_then(Val::u) else { return };
                if self.path_of(&props).is_none() || !self.first_write(pid, k) {
                    return;
                }
                let Some(path) = self.path_of(&props).cloned() else { return };
                let mut e = Event::new(Category::FileEvent, Source::Etw, pid).with("TargetFilename", path);
                e.bytes = get(&props, "IOSize").and_then(Val::u);
                self.em.send(e);
            }
            (KERNEL_FILE, 26) | (KERNEL_FILE, 27) | (KERNEL_FILE, 30) => {
                if pid == self.own_pid || pid <= 4 {
                    return;
                }
                let Some(raw) = get(&props, "FilePath").or_else(|| get(&props, "FileName")).and_then(Val::s) else { return };
                let path = self.devices.to_dos(raw);
                if ignored(&path, &self.own_dirs) {
                    return;
                }
                let old = self.path_of(&props).cloned();
                let e = match id {
                    26 => Event::new(Category::FileDelete, Source::Etw, pid).with("TargetFilename", path),
                    27 => {
                        // RenamePath carries the new name; the old one is the
                        // name the file key had until now.
                        let mut e = Event::new(Category::FileRename, Source::Etw, pid).with("TargetFilename", path.clone());
                        if let Some(o) = old.filter(|o| !o.eq_ignore_ascii_case(&path)) {
                            e.set("SourceFilename", o);
                        }
                        if let Some(k) = get(&props, "FileKey").and_then(Val::u) {
                            self.remember_name(k, path.clone());
                            self.names.insert(k, path);
                        }
                        e
                    }
                    _ => Event::new(Category::FileEvent, Source::Etw, pid).with("TargetFilename", path).with("EventType", "create"),
                };
                self.em.send(e);
            }
            (DNS_CLIENT, 3008) => {
                let name = get(&props, "QueryName").and_then(Val::s).unwrap_or_default().to_string();
                let results = get(&props, "QueryResults").and_then(Val::s).unwrap_or_default().to_string();
                if name.is_empty() {
                    return;
                }
                self.em.send(Event::new(Category::DnsQuery, Source::Etw, pid).with("QueryName", name).with("QueryResults", results));
            }
            (KERNEL_NETWORK, 12) | (KERNEL_NETWORK, 28) => {
                let owner = get(&props, "PID").and_then(Val::u).map(|v| v as u32).unwrap_or(pid);
                let ip = match get(&props, "daddr") {
                    Some(Val::U(v)) => std::net::Ipv4Addr::from((*v as u32).to_le_bytes()).to_string(),
                    Some(Val::Bytes(b)) if b.len() == 16 => {
                        let a: [u8; 16] = b.as_slice().try_into().unwrap_or([0; 16]);
                        std::net::Ipv6Addr::from(a).to_string()
                    }
                    _ => return,
                };
                let port = get(&props, "dport").and_then(Val::u).map(|p| (p as u16).swap_bytes()).unwrap_or(0);
                self.em.send(
                    Event::new(Category::NetworkConnection, Source::Etw, owner)
                        .with("DestinationIp", ip)
                        .with("DestinationPort", port.to_string())
                        .with("Initiated", "true"),
                );
            }
            _ => {}
        }
    }
}

/// A process's command line in one system call
/// (`NtQueryInformationProcess`, `ProcessCommandLineInformation`), which
/// needs only PROCESS_QUERY_LIMITED_INFORMATION.
pub fn command_line(pid: u32) -> Option<String> {
    use windows::Wdk::System::Threading::{NtQueryInformationProcess, PROCESSINFOCLASS};
    use windows::Win32::Foundation::{CloseHandle, UNICODE_STRING};
    use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
    const PROCESS_COMMAND_LINE_INFORMATION: PROCESSINFOCLASS = PROCESSINFOCLASS(60);
    // SAFETY: the handle is closed below; the buffer is sized by the first
    // call and the UNICODE_STRING it holds points inside that buffer.
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut len = 0u32;
        let _ = NtQueryInformationProcess(h, PROCESS_COMMAND_LINE_INFORMATION, std::ptr::null_mut(), 0, &mut len);
        let mut out = None;
        if len as usize >= std::mem::size_of::<UNICODE_STRING>() && len < 1 << 20 {
            let mut buf = vec![0u64; (len as usize).div_ceil(8)];
            if NtQueryInformationProcess(h, PROCESS_COMMAND_LINE_INFORMATION, buf.as_mut_ptr().cast(), len, &mut len).is_ok() {
                let us = &*buf.as_ptr().cast::<UNICODE_STRING>();
                if !us.Buffer.is_null() && us.Length > 0 {
                    out = Some(String::from_utf16_lossy(std::slice::from_raw_parts(us.Buffer.0, us.Length as usize / 2)));
                }
            }
        }
        let _ = CloseHandle(h);
        out
    }
}

unsafe extern "system" fn callback(rec: *mut EVENT_RECORD) {
    // SAFETY: UserContext is the `State` pointer set in `start`, valid until
    // ProcessTrace returns (the state is dropped only after that).
    unsafe {
        let Some(rec) = rec.as_ref() else { return };
        let t = std::time::Instant::now();
        let slot = match rec.EventHeader.ProviderId {
            KERNEL_PROCESS => 0,
            KERNEL_FILE => 1,
            DNS_CLIENT => 2,
            KERNEL_NETWORK => 3,
            _ => 4,
        };
        RAW[slot].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let state = rec.UserContext.cast::<State>();
        if let Some(s) = state.as_mut() {
            s.on_event(rec);
        }
        CALLBACK_NS[slot].fetch_add(t.elapsed().as_nanos() as u64, std::sync::atomic::Ordering::Relaxed);
    }
}

/// Session properties with room for the logger name after them.
fn properties() -> Vec<u8> {
    let name = wide(SESSION);
    let size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() + name.len() * 2;
    let mut buf = vec![0u8; size];
    let p = buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>();
    // SAFETY: `buf` is large enough for the struct plus the name; written in bounds.
    unsafe {
        (*p).Wnode.BufferSize = size as u32;
        (*p).Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        (*p).Wnode.ClientContext = 1; // QPC timestamps
        (*p).LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        (*p).LoggerNameOffset = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() as u32;
        (*p).BufferSize = 64;
        (*p).MinimumBuffers = 8;
        (*p).MaximumBuffers = 64;
        (*p).FlushTimer = 1;
    }
    buf
}

/// Stops a session left over by a crashed agent.
pub fn stop_session() {
    let mut props = properties();
    let name = wide(SESSION);
    // SAFETY: props buffer is valid and sized; a missing session is fine.
    unsafe {
        let _ = ControlTraceW(CONTROLTRACE_HANDLE::default(), PCWSTR(name.as_ptr()), props.as_mut_ptr().cast(), EVENT_TRACE_CONTROL_STOP);
    }
}

fn enable(session: CONTROLTRACE_HANDLE, guid: &GUID, level: u8, keywords: u64, ids: Option<&[u16]>) -> WIN32_ERROR {
    // EVENT_FILTER_EVENT_ID: FilterIn(BOOLEAN) Reserved(u8) Count(u16) Events[]
    let filter_buf: Vec<u8> = ids
        .map(|ids| {
            let mut b = vec![1u8, 0];
            b.extend_from_slice(&(ids.len() as u16).to_le_bytes());
            for i in ids {
                b.extend_from_slice(&i.to_le_bytes());
            }
            b
        })
        .unwrap_or_default();
    let mut desc =
        EVENT_FILTER_DESCRIPTOR { Ptr: filter_buf.as_ptr() as u64, Size: filter_buf.len() as u32, Type: EVENT_FILTER_TYPE_EVENT_ID };
    let params = ENABLE_TRACE_PARAMETERS {
        Version: ENABLE_TRACE_PARAMETERS_VERSION_2,
        EnableFilterDesc: if ids.is_some() { &mut desc } else { std::ptr::null_mut() },
        FilterDescCount: u32::from(ids.is_some()),
        ..Default::default()
    };
    // SAFETY: `params`, `desc` and `filter_buf` outlive the call.
    unsafe { EnableTraceEx2(session, guid, EVENT_CONTROL_CODE_ENABLE_PROVIDER.0, level, keywords, 0, 0, Some(&params)) }
}

/// Starts the session and its consumer thread. Returns the providers enabled.
/// `sysmon_has_processes`: Sysmon already reports process starts.
pub fn start(em: Emitter, stop: &StopToken, sysmon_has_processes: bool, watch: super::ReadWatch) -> Result<Vec<String>, String> {
    stop_session();
    let name = wide(SESSION);
    let mut props = properties();
    let mut session = CONTROLTRACE_HANDLE::default();
    // SAFETY: valid props buffer and NUL-terminated name.
    let r = unsafe { StartTraceW(&mut session, PCWSTR(name.as_ptr()), props.as_mut_ptr().cast()) };
    if r != ERROR_SUCCESS && r != ERROR_ALREADY_EXISTS {
        return Err(format!("cannot start the trace session (error {}): administrator rights or Performance Log Users are needed", r.0));
    }
    let mut enabled = Vec::new();
    for (label, guid, level, kw, ids) in [
        ("etw:kernel-process", KERNEL_PROCESS, 4u8, 0x10u64, None),
        ("etw:kernel-file", KERNEL_FILE, 4, FILE_KEYWORDS, None),
        ("etw:dns-client", DNS_CLIENT, 4, u64::MAX, None),
        ("etw:kernel-network", KERNEL_NETWORK, 4, 0x10 | 0x20, Some(&[12u16, 28][..])),
    ] {
        let r = enable(session, &guid, level, kw, ids);
        if r == ERROR_SUCCESS {
            if guid == KERNEL_FILE {
                // Ask for a rundown of open files, so writes to files opened
                // before the session started can be named.
                // SAFETY: plain call on a live session handle.
                let _ = unsafe { EnableTraceEx2(session, &guid, EVENT_CONTROL_CODE_CAPTURE_STATE.0, level, kw, 0, 0, None) };
            }
            enabled.push(label.to_string());
        } else {
            tracing::warn!(provider = label, error = r.0, "could not enable an ETW provider");
        }
    }
    if enabled.is_empty() {
        stop_session();
        return Err("no ETW provider could be enabled".into());
    }
    let own_dirs = crate::config::own_dirs().iter().map(|d| d.display().to_string().to_lowercase()).collect();
    let state = Box::new(State {
        em,
        layouts: HashMap::new(),
        devices: DeviceMap::load(),
        names: HashMap::new(),
        name_order: VecDeque::new(),
        objects: HashMap::new(),
        object_order: VecDeque::new(),
        recent: HashMap::new(),
        recent_order: VecDeque::new(),
        own_dirs,
        watch,
        own_pid: std::process::id(),
        process_events: !sysmon_has_processes,
        debug: std::env::var("KHANDAQ_ETW_DEBUG").ok().filter(|s| !s.is_empty()),
    });
    let state_ptr = Box::into_raw(state);
    let stop2 = stop.clone();
    let state_addr = state_ptr as usize;
    std::thread::Builder::new()
        .name("behaviour etw".into())
        .spawn(move || {
            let mut name = wide(SESSION);
            let mut logfile =
                EVENT_TRACE_LOGFILEW { LoggerName: PWSTR(name.as_mut_ptr()), Context: state_addr as *mut c_void, ..Default::default() };
            logfile.Anonymous1.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
            logfile.Anonymous2.EventRecordCallback = Some(callback);
            // SAFETY: logfile is fully initialised; the handle is closed below.
            let handle = unsafe { OpenTraceW(&mut logfile) };
            if handle.Value == u64::MAX {
                tracing::error!("could not open the behaviour trace for reading");
                // SAFETY: reclaim the box we leaked for the callback.
                drop(unsafe { Box::from_raw(state_addr as *mut State) });
                return;
            }
            // Stopping the session makes ProcessTrace return.
            let watcher_stop = stop2.clone();
            let watcher = std::thread::spawn(move || {
                while !watcher_stop.wait(Duration::from_millis(500)) {}
                stop_session();
            });
            // SAFETY: valid handle from OpenTraceW.
            let r = unsafe { ProcessTrace(&[handle], None, None) };
            if r != ERROR_SUCCESS && !stop2.is_stopped() {
                tracing::warn!(error = r.0, "behaviour trace ended");
            }
            // SAFETY: handle from OpenTraceW, closed once.
            unsafe {
                let _ = CloseTrace(handle);
            }
            let _ = watcher.join();
            // SAFETY: ProcessTrace has returned; no callback can run any more.
            drop(unsafe { Box::from_raw(state_addr as *mut State) });
        })
        .map_err(|e| e.to_string())?;
    Ok(enabled)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Live check of what Kernel-File reports for a write and a rename
    /// (needs administrator rights): `cargo test -p khandaq-av --lib
    /// etw_live -- --ignored --nocapture`, elevated.
    #[test]
    #[ignore = "needs administrator rights and a real ETW session"]
    fn etw_live_write_rename_delete() {
        let dir = tempfile::tempdir().unwrap();
        let old = dir.path().join("live-test.docx");
        std::fs::write(&old, b"before the session").unwrap();
        let (tx, rx) = std::sync::mpsc::sync_channel(65536);
        let stop = StopToken::new();
        let names = start(Emitter::new(tx, "etw"), &stop, false, Default::default()).expect("ETW session (run elevated)");
        println!("providers: {names:?}");
        std::thread::sleep(Duration::from_secs(2));
        // Another process: the agent's own file activity is filtered out.
        let new = dir.path().join("live-test.docx.locked");
        let script = format!(
            "Set-Content -LiteralPath '{o}' -Value ('x' * 100000); Rename-Item -LiteralPath '{o}' -NewName 'live-test.docx.locked'; Start-Sleep -Milliseconds 300; Remove-Item -LiteralPath '{n}'",
            o = old.display(),
            n = new.display()
        );
        let child = std::process::Command::new("powershell").args(["-NoProfile", "-Command", &script]).status().unwrap();
        assert!(child.success());
        let t = Instant::now();
        let mut seen = Vec::new();
        while t.elapsed() < Duration::from_secs(6) {
            if let Ok(e) = rx.recv_timeout(Duration::from_millis(200))
                && e.get("TargetFilename").is_some_and(|f| f.contains("live-test"))
            {
                println!("{:?} pid={} target={:?} source={:?}", e.category, e.pid, e.get("TargetFilename"), e.get("SourceFilename"));
                seen.push(e);
            }
        }
        stop.stop();
        std::thread::sleep(Duration::from_secs(1));
        let lower = |s: &str| s.to_lowercase();
        let name = |p: &std::path::Path| lower(&p.display().to_string());
        assert!(
            seen.iter().any(|e| e.category == Category::FileEvent && e.get("TargetFilename").map(lower) == Some(name(&old))),
            "write to a file named before the session"
        );
        assert!(
            seen.iter().any(|e| e.category == Category::FileRename
                && e.get("TargetFilename").map(lower) == Some(name(&new))
                && e.get("SourceFilename").map(lower) == Some(name(&old))),
            "rename with old and new names"
        );
        assert!(seen.iter().any(|e| e.category == Category::FileDelete), "delete");
    }

    #[test]
    fn reads_a_command_line() {
        let mut child = std::process::Command::new("cmd").args(["/c", "ping -n 3 127.0.0.1 >NUL"]).spawn().unwrap();
        let cmd = command_line(child.id()).unwrap_or_default();
        let _ = child.kill();
        let _ = child.wait();
        assert!(cmd.contains("ping -n 3"), "{cmd}");
    }

    #[test]
    fn device_paths_map_to_drive_letters() {
        let m = DeviceMap(vec![(r"\Device\HarddiskVolume10".into(), "D:".into()), (r"\Device\HarddiskVolume1".into(), "C:".into())]);
        assert_eq!(m.to_dos(r"\Device\HarddiskVolume1\Users\a\x.txt"), r"C:\Users\a\x.txt");
        assert_eq!(m.to_dos(r"\Device\HarddiskVolume10\data"), r"D:\data");
        assert_eq!(m.to_dos(r"\Device\HarddiskVolume12\data"), r"\Device\HarddiskVolume12\data");
        assert_eq!(m.to_dos(r"\??\C:\x"), r"C:\x");
        let live = DeviceMap::load();
        assert!(live.0.iter().any(|(_, d)| d == "C:"));
    }

    #[test]
    fn system_and_own_paths_are_ignored() {
        let own = vec![r"c:\programdata\al-khandaq".to_string()];
        assert!(ignored_path(r"c:\windows\system32\config\software", &own));
        assert!(ignored_path(r"c:\programdata\al-khandaq\behaviour.json", &own));
        assert!(ignored_path(r"\device\namedpipe\x", &own));
        assert!(!ignored_path(r"c:\users\a\documents\report.docx", &own));
        assert!(!ignored_path(r"d:\photos\a.jpg", &own));
    }

    #[test]
    fn a_reused_file_address_drops_the_old_name() {
        let (tx, _rx) = std::sync::mpsc::sync_channel(1);
        let mut s = State {
            em: Emitter::new(tx, "etw"),
            layouts: HashMap::new(),
            devices: DeviceMap(Vec::new()),
            names: HashMap::new(),
            name_order: VecDeque::new(),
            objects: HashMap::new(),
            object_order: VecDeque::new(),
            recent: HashMap::new(),
            recent_order: VecDeque::new(),
            own_dirs: Vec::new(),
            watch: Default::default(),
            own_pid: 1,
            process_events: false,
            debug: None,
        };
        let layout = vec![
            Prop { name: "FileKey".into(), in_type: 16, out_type: 0, flags: 0, length: 0 },
            Prop { name: "FileObject".into(), in_type: 16, out_type: 0, flags: 0, length: 0 },
        ];
        let write = Props { layout: &layout, vals: vec![Val::U(7), Val::U(9)] };
        let kept = r"C:\Users\a\Documents\report.docx";
        s.remember_object(9, kept.into());
        assert_eq!(s.path_of(&write).map(String::as_str), Some(kept));
        s.remember_object(9, r"C:\Windows\Temp\x".into());
        assert_eq!(s.path_of(&write), None, "another program's file at the same address");
        s.remember_name(7, kept.into());
        assert_eq!(s.path_of(&write).map(String::as_str), Some(kept));
        s.remember_name(7, r"C:\Program Files\x\y".into());
        assert_eq!(s.path_of(&write), None);
    }

    #[test]
    fn decodes_fixed_and_string_properties() {
        let layout = vec![
            Prop { name: "FileKey".into(), in_type: 16, out_type: 0, flags: 0, length: 0 },
            Prop { name: "FileName".into(), in_type: 1, out_type: 0, flags: 0, length: 0 },
            Prop { name: "Size".into(), in_type: 8, out_type: 0, flags: 0, length: 0 },
        ];
        let mut data = 0xABCDu64.to_le_bytes().to_vec();
        data.extend("C:\\a".encode_utf16().flat_map(u16::to_le_bytes));
        data.extend([0, 0]);
        data.extend(7u32.to_le_bytes());
        let p = Props { layout: &layout, vals: decode(&layout, &data, 8) };
        assert_eq!(get(&p, "FileKey").and_then(Val::u), Some(0xABCD));
        assert_eq!(get(&p, "filename").and_then(Val::s), Some("C:\\a"));
        assert_eq!(get(&p, "Size").and_then(Val::u), Some(7));
        // Truncated payloads stop cleanly.
        assert!(decode(&layout, &data[..4], 8).is_empty());
        assert!(ignored(r"C:\Windows\Temp\x", &[]) && ignored(r"C:\PROGRAM FILES\x", &[]) && !ignored(r"C:\Users\a\x.docx", &[]));
    }
}
