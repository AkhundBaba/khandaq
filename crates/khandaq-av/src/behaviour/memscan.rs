//! YARA scans of a flagged process's memory.
//!
//! Only private, committed, executable regions are read: where unpacked or
//! injected code lives, and where a packed file on disk shows its real
//! content. Windows uses `VirtualQueryEx` + `ReadProcessMemory`; Linux reads
//! `/proc/<pid>/maps` and `/proc/<pid>/mem` (anonymous executable mappings).
//! macOS needs `task_for_pid`, which needs an entitlement: not done.
//!
//! The bytes are scanned through the normal engine, so with the scan worker
//! available they are matched in the sandboxed `khandaq-scan-worker`, not in
//! the agent. Scans are rate-limited (one per [`MIN_GAP`], each pid once)
//! and bounded ([`MAX_BYTES`] per process).

use std::collections::{HashSet, VecDeque};
use std::time::{Duration, Instant};

use super::Engine;
use super::store::{Detection, Kind, State};

pub const MIN_GAP: Duration = Duration::from_secs(10);
pub const MAX_BYTES: usize = 64 * 1024 * 1024;
#[cfg_attr(not(any(windows, target_os = "linux")), allow(dead_code))]
const MAX_REGION: usize = 16 * 1024 * 1024;
const MAX_QUEUE: usize = 32;

#[derive(Default)]
pub struct Queue {
    pending: VecDeque<(u32, String)>,
    done: HashSet<u32>,
    last: Option<Instant>,
}

impl Queue {
    pub fn push(&mut self, pid: u32, why: String) {
        if self.done.contains(&pid) || self.pending.iter().any(|(p, _)| *p == pid) || self.pending.len() >= MAX_QUEUE {
            return;
        }
        self.pending.push_back((pid, why));
    }

    /// Runs at most one scan, when the rate limit allows.
    pub fn run_one(&mut self, engine: &Engine) -> Option<Detection> {
        if self.last.is_some_and(|t| t.elapsed() < MIN_GAP) {
            return None;
        }
        let (pid, why) = self.pending.pop_front()?;
        self.last = Some(Instant::now());
        self.done.insert(pid);
        if self.done.len() > 10_000 {
            self.done.clear();
        }
        let started = Instant::now();
        let hits = scan_process(pid);
        tracing::info!(pid, hits = hits.as_ref().map_or(0, Vec::len), ms = started.elapsed().as_millis() as u64, "memory scan ({why})");
        let hits = hits.ok()?;
        let first = hits.first()?;
        let mut d = engine_detection(engine, pid, first, &why);
        d.evidence.insert("matches".into(), hits.iter().map(|h| h.rule.clone()).collect::<Vec<_>>().join(", "));
        Some(d)
    }
}

fn engine_detection(engine: &Engine, pid: u32, hit: &Hit, why: &str) -> Detection {
    let chain = engine.procs.ancestry(pid);
    let me = chain.first();
    Detection {
        id: format!("{}-{pid}-mem", khandaq_time::UtcTimestamp::now().timestamp_millis()),
        at: khandaq_time::UtcTimestamp::now(),
        kind: Kind::Memory,
        title: format!("Malicious code in memory: {}", hit.rule),
        level: hit.level.clone(),
        rule_id: hit.rule.clone(),
        rule_author: hit.author.clone(),
        rule_license: hit.license.clone(),
        rule_source: hit.source.clone(),
        pid,
        image: me.map(|p| p.image.clone()).unwrap_or_default(),
        cmdline: me.map(|p| p.cmdline.clone()).unwrap_or_default(),
        tree: chain.iter().rev().map(|p| super::store::ProcNode { pid: p.pid, image: p.image.clone(), cmdline: String::new() }).collect(),
        summary: format!("YARA rule {} matched in its memory at 0x{:x} (scanned because: {why})", hit.rule, hit.address),
        summary_key: None,
        evidence: [("address".to_string(), format!("0x{:x}", hit.address)), ("region_size".to_string(), hit.region_size.to_string())]
            .into_iter()
            .collect(),
        state: State::Alerted,
        suspended: Vec::new(),
        started: Default::default(),
        quarantined: None,
        simulated: false,
        attack: vec!["T1055".into()],
    }
}

/// One rule match in a region.
#[derive(Debug, Clone)]
pub struct Hit {
    pub rule: String,
    pub level: String,
    pub author: String,
    pub license: String,
    pub source: String,
    pub address: u64,
    pub region_size: usize,
}

/// Scans `pid`'s private executable memory with the shared engine.
pub fn scan_process(pid: u32) -> Result<Vec<Hit>, String> {
    let engine = crate::engine::shared().map_err(|e| e.to_string())?;
    let mut scanner = engine.scanner(crate::engine::ScanOptions::default());
    let mut hits = Vec::new();
    let mut total = 0usize;
    imp::regions(pid, &mut |address, data| {
        total += data.len();
        let label = std::path::PathBuf::from(format!("memory-{pid}-{address:x}.bin"));
        let report = scanner.scan_bytes(&label, data);
        for d in report.detections {
            hits.push(Hit {
                level: format!("{:?}", d.severity()).to_ascii_lowercase(),
                rule: d.info.rule.clone(),
                author: d.info.author.clone(),
                license: d.info.license.clone(),
                source: d.info.source.clone(),
                address,
                region_size: data.len(),
            });
        }
        total < MAX_BYTES
    })?;
    Ok(hits)
}

#[cfg(windows)]
pub mod imp {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Diagnostics::Debug::ReadProcessMemory;
    use windows::Win32::System::Memory::{
        MEM_COMMIT, MEM_PRIVATE, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY,
        PAGE_GUARD, PAGE_NOACCESS, VirtualQueryEx,
    };
    use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ};

    /// Calls `f(address, bytes)` for each private executable region; stops when it returns false.
    pub fn regions(pid: u32, f: &mut dyn FnMut(u64, &[u8]) -> bool) -> Result<(), String> {
        // SAFETY: the handle is closed on every path below; buffers are sized to the reads.
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid)
                .map_err(|e| format!("cannot open process {pid}: {e}"))?;
            let mut addr: usize = 0;
            let exec = PAGE_EXECUTE.0 | PAGE_EXECUTE_READ.0 | PAGE_EXECUTE_READWRITE.0 | PAGE_EXECUTE_WRITECOPY.0;
            let mut buf = Vec::new();
            loop {
                let mut mbi = MEMORY_BASIC_INFORMATION::default();
                let n = VirtualQueryEx(h, Some(addr as *const _), &mut mbi, std::mem::size_of::<MEMORY_BASIC_INFORMATION>());
                if n == 0 {
                    break;
                }
                let base = mbi.BaseAddress as usize;
                let size = mbi.RegionSize;
                let readable = mbi.Protect.0 & (PAGE_GUARD.0 | PAGE_NOACCESS.0) == 0;
                if mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE && mbi.Protect.0 & exec != 0 && readable {
                    let len = size.min(super::MAX_REGION);
                    buf.resize(len, 0);
                    let mut read = 0usize;
                    if ReadProcessMemory(h, base as *const _, buf.as_mut_ptr().cast(), len, Some(&mut read)).is_ok()
                        && read > 0
                        && !f(base as u64, &buf[..read])
                    {
                        break;
                    }
                }
                match base.checked_add(size) {
                    Some(next) if next > addr => addr = next,
                    _ => break,
                }
            }
            let _ = CloseHandle(h);
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
pub mod imp {
    use std::io::{Read, Seek, SeekFrom};

    /// `(start, end)` of anonymous (or heap/stack) private executable mappings in a maps file.
    pub fn exec_anon(maps: &str) -> Vec<(u64, u64)> {
        maps.lines()
            .filter_map(|l| {
                let mut it = l.split_whitespace();
                let range = it.next()?;
                let perms = it.next()?;
                let path = it.nth(3).unwrap_or("");
                if !(perms.contains('x') && perms.ends_with('p'))
                    || !(path.is_empty() || path.starts_with('[') || path.contains("(deleted)") || path.starts_with("/memfd:"))
                {
                    return None;
                }
                let (a, b) = range.split_once('-')?;
                Some((u64::from_str_radix(a, 16).ok()?, u64::from_str_radix(b, 16).ok()?))
            })
            .filter(|(a, b)| b > a)
            .collect()
    }

    pub fn regions(pid: u32, f: &mut dyn FnMut(u64, &[u8]) -> bool) -> Result<(), String> {
        let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).map_err(|e| format!("cannot read maps of {pid}: {e}"))?;
        let mut mem = std::fs::File::open(format!("/proc/{pid}/mem")).map_err(|e| format!("cannot open memory of {pid}: {e}"))?;
        let mut buf = Vec::new();
        for (start, end) in exec_anon(&maps) {
            let len = ((end - start) as usize).min(super::MAX_REGION);
            buf.resize(len, 0);
            if mem.seek(SeekFrom::Start(start)).is_err() {
                continue;
            }
            let mut read = 0;
            while read < len {
                match mem.read(&mut buf[read..]) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => read += n,
                }
            }
            if read > 0 && !f(start, &buf[..read]) {
                break;
            }
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        #[test]
        fn picks_anonymous_executable_mappings_only() {
            let maps = "\
55d0c0a00000-55d0c0a21000 r-xp 00000000 08:01 123 /usr/bin/cat
7f00aa000000-7f00aa100000 rwxp 00000000 00:00 0
7f00ab000000-7f00ab001000 r-xp 00000000 00:00 0 [vdso]
7f00ac000000-7f00ac010000 rw-p 00000000 00:00 0 [heap]
7f00ad000000-7f00ad010000 r-xp 00000000 00:05 9 /memfd:payload (deleted)
7f00ae000000-7f00ae010000 r-xs 00000000 00:05 9
";
            assert_eq!(
                super::exec_anon(maps),
                vec![(0x7f00aa000000, 0x7f00aa100000), (0x7f00ab000000, 0x7f00ab001000), (0x7f00ad000000, 0x7f00ad010000)]
            );
        }

        #[test]
        fn reads_own_memory() {
            let mut n = 0usize;
            super::regions(std::process::id(), &mut |_, d| {
                n += d.len();
                true
            })
            .unwrap();
            // [vdso] at least.
            assert!(n > 0);
        }
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
pub mod imp {
    pub fn regions(_pid: u32, _f: &mut dyn FnMut(u64, &[u8]) -> bool) -> Result<(), String> {
        Err("memory scanning needs task_for_pid, which needs an Apple entitlement".into())
    }
}

#[cfg(all(test, windows))]
mod tests {
    use windows::Win32::System::Memory::{MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_EXECUTE_READWRITE, VirtualAlloc, VirtualFree};

    /// A marker written into a private executable page of this process is
    /// found by walking our own memory the way a scan walks a suspect's.
    #[test]
    fn finds_a_marker_in_private_executable_memory() {
        let marker = b"KHANDAQ-MEMSCAN-TEST-MARKER-7f3a";
        // SAFETY: a fresh RWX page, written within bounds, freed below.
        let p = unsafe { VirtualAlloc(None, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE) };
        assert!(!p.is_null());
        unsafe { std::ptr::copy_nonoverlapping(marker.as_ptr(), p.cast::<u8>().add(100), marker.len()) };
        let mut found = false;
        super::imp::regions(std::process::id(), &mut |addr, data| {
            if addr == p as u64 && data.windows(marker.len()).any(|w| w == marker) {
                found = true;
            }
            true
        })
        .unwrap();
        unsafe {
            let _ = VirtualFree(p, 0, MEM_RELEASE);
        }
        assert!(found);
    }
}
