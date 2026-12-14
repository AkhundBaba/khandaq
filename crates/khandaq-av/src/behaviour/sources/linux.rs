//! Linux event sources (no eBPF):
//!
//! - **Processes**: the kernel proc connector (netlink `NETLINK_CONNECTOR`,
//!   `CN_IDX_PROC`), which reports every exec and exit; the image, command
//!   line and parent are read from `/proc/<pid>` at once. Needs root
//!   (CAP_NET_ADMIN); without it `/proc` is polled every second.
//! - **File writes**: fanotify `FAN_CLOSE_WRITE` on the mounts holding the
//!   home folders (root). Gives the writing pid and the path.
//! - **Renames and deletes**: inotify on the home folders (bounded depth and
//!   watch count). inotify has no pid, so a rename is attributed to the last
//!   process that wrote the old file (from fanotify), which is how
//!   ransomware works: write the encrypted copy, then rename it.
//! - **Connections**: `/proc/net/tcp` and `tcp6` polled every few seconds;
//!   new remote addresses are resolved to a pid through `/proc/*/fd`.

use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use khandaq_core::StopToken;

use super::{Emitter, Started};
use crate::behaviour::event::{Category, Event, Source};

type LastWriter = Arc<Mutex<HashMap<PathBuf, (u32, Instant)>>>;

pub fn start(tx: std::sync::mpsc::SyncSender<crate::behaviour::event::Event>, stop: &StopToken, watch: &super::ReadWatch) -> Started {
    let mut s = Started::default();
    let writers: LastWriter = Arc::default();

    let em = Emitter::new(tx.clone(), "proc");
    match proc_connector() {
        Ok(fd) => {
            let (em2, stop2) = (em.clone(), stop.clone());
            spawn("behaviour proc", move || proc_loop(fd, &em2, &stop2));
            s.names.push("proc-connector".into());
        }
        Err(e) => {
            s.problems.push(format!("proc connector: {e}; polling /proc instead"));
            let (em2, stop2) = (em.clone(), stop.clone());
            spawn("behaviour proc poll", move || poll_procs(&em2, &stop2));
            s.names.push("proc-poll".into());
        }
    }
    s.emitters.push(em);

    let homes = home_roots();
    let em = Emitter::new(tx.clone(), "fanotify");
    match fanotify_writes(&homes, &read_dirs(&homes, watch)) {
        Ok(fd) => {
            let (em2, stop2, w, watch2) = (em.clone(), stop.clone(), writers.clone(), watch.clone());
            spawn("behaviour fanotify", move || fanotify_loop(fd, &em2, &stop2, &w, &watch2));
            s.names.push("fanotify".into());
            s.emitters.push(em);
        }
        Err(e) => s.problems.push(format!("fanotify: {e}; renames are seen without the writing process")),
    }

    let em = Emitter::new(tx.clone(), "inotify");
    match Inotify::new(&homes) {
        Ok(ino) => {
            let (em2, stop2, w) = (em.clone(), stop.clone(), writers);
            spawn("behaviour inotify", move || ino.run(&em2, &stop2, &w));
            s.names.push("inotify".into());
            s.emitters.push(em);
        }
        Err(e) => s.problems.push(format!("inotify: {e}")),
    }

    let em = Emitter::new(tx, "net");
    let (em2, stop2) = (em.clone(), stop.clone());
    spawn("behaviour net", move || poll_connections(&em2, &stop2));
    s.names.push("proc-net".into());
    s.emitters.push(em);
    s
}

fn spawn(name: &str, f: impl FnOnce() + Send + 'static) {
    if let Err(e) = std::thread::Builder::new().name(name.into()).spawn(f) {
        tracing::error!(error = %e, "could not start {name}");
    }
}

fn home_roots() -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> =
        std::fs::read_dir("/home").into_iter().flatten().filter_map(Result::ok).map(|e| e.path()).filter(|p| p.is_dir()).collect();
    if Path::new("/root").is_dir() {
        out.push(PathBuf::from("/root"));
    }
    if out.is_empty()
        && let Some(h) = std::env::var_os("HOME")
    {
        out.push(PathBuf::from(h));
    }
    out
}

// ------------------------------------------------------------ processes

/// What `/proc/<pid>` says about a process.
pub fn read_proc(pid: u32) -> Option<Event> {
    let base = PathBuf::from(format!("/proc/{pid}"));
    let image = std::fs::read_link(base.join("exe")).ok()?.display().to_string();
    let cmd = std::fs::read(base.join("cmdline")).ok().map(|b| parse_cmdline(&b)).unwrap_or_default();
    let ppid = std::fs::read_to_string(base.join("status")).ok().and_then(|s| parse_ppid(&s));
    let uid = std::fs::read_to_string(base.join("status"))
        .ok()
        .and_then(|s| s.lines().find(|l| l.starts_with("Uid:")).and_then(|l| l.split_whitespace().nth(1).map(str::to_string)));
    let mut e = Event::new(Category::ProcessCreation, Source::ProcConnector, pid).with("Image", image).with("CommandLine", cmd);
    if let Some(p) = ppid {
        e.set("ParentProcessId", p.to_string());
    }
    if let Some(u) = uid {
        e.set("User", u);
    }
    Some(e)
}

pub fn parse_cmdline(raw: &[u8]) -> String {
    raw.split(|b| *b == 0).filter(|a| !a.is_empty()).map(|a| String::from_utf8_lossy(a).into_owned()).collect::<Vec<_>>().join(" ")
}

pub fn parse_ppid(status: &str) -> Option<u32> {
    status.lines().find_map(|l| l.strip_prefix("PPid:")).and_then(|v| v.trim().parse().ok())
}

const NETLINK_CONNECTOR: libc::c_int = 11;
const CN_IDX_PROC: u32 = 1;
const CN_VAL_PROC: u32 = 1;
const PROC_CN_MCAST_LISTEN: u32 = 1;
const PROC_EVENT_EXEC: u32 = 0x0000_0002;
const PROC_EVENT_EXIT: u32 = 0x8000_0000;

fn proc_connector() -> std::io::Result<OwnedFd> {
    // SAFETY: plain socket/bind/send calls with correctly sized structs.
    unsafe {
        let fd = libc::socket(libc::AF_NETLINK, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, NETLINK_CONNECTOR);
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let fd = OwnedFd::from_raw_fd(fd);
        let mut addr: libc::sockaddr_nl = std::mem::zeroed();
        addr.nl_family = libc::AF_NETLINK as u16;
        addr.nl_pid = 0;
        addr.nl_groups = CN_IDX_PROC;
        if libc::bind(fd.as_raw_fd(), (&addr as *const libc::sockaddr_nl).cast(), std::mem::size_of::<libc::sockaddr_nl>() as u32) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        // nlmsghdr(16) + cn_msg(20) + op(4)
        let mut msg = [0u8; 40];
        msg[0..4].copy_from_slice(&40u32.to_ne_bytes());
        msg[4..6].copy_from_slice(&(libc::NLMSG_DONE as u16).to_ne_bytes());
        msg[12..16].copy_from_slice(&(std::process::id()).to_ne_bytes());
        msg[16..20].copy_from_slice(&CN_IDX_PROC.to_ne_bytes());
        msg[20..24].copy_from_slice(&CN_VAL_PROC.to_ne_bytes());
        msg[32..34].copy_from_slice(&4u16.to_ne_bytes());
        msg[36..40].copy_from_slice(&PROC_CN_MCAST_LISTEN.to_ne_bytes());
        if libc::send(fd.as_raw_fd(), msg.as_ptr().cast(), msg.len(), 0) < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let tv = libc::timeval { tv_sec: 0, tv_usec: 500_000 };
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&tv as *const libc::timeval).cast(),
            std::mem::size_of::<libc::timeval>() as u32,
        );
        Ok(fd)
    }
}

/// (what, pid) from one proc connector datagram.
pub fn parse_proc_event(buf: &[u8]) -> Option<(u32, u32)> {
    // nlmsghdr 16, cn_msg 20, then proc_event: what u32, cpu u32, timestamp u64, data...
    let ev = buf.get(36..)?;
    let what = u32::from_ne_bytes(ev.get(0..4)?.try_into().ok()?);
    // exec: process_pid at data offset 0 (pid), then tgid; exit: same layout.
    let tgid = u32::from_ne_bytes(ev.get(20..24)?.try_into().ok()?);
    Some((what, tgid))
}

fn proc_loop(fd: OwnedFd, em: &Emitter, stop: &StopToken) {
    let mut buf = [0u8; 4096];
    while !stop.is_stopped() {
        // SAFETY: reading into a stack buffer of its own length.
        let n = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n <= 0 {
            continue;
        }
        let Some((what, pid)) = parse_proc_event(&buf[..n as usize]) else { continue };
        let sent = match what {
            PROC_EVENT_EXEC => read_proc(pid).is_none_or(|e| em.send(e)),
            PROC_EVENT_EXIT => em.send(Event::new(Category::ProcessTermination, Source::ProcConnector, pid)),
            _ => true,
        };
        if !sent {
            break;
        }
    }
}

fn poll_procs(em: &Emitter, stop: &StopToken) {
    let mut known: HashSet<u32> = list_pids().into_iter().collect();
    while !stop.wait(Duration::from_secs(1)) {
        let now: HashSet<u32> = list_pids().into_iter().collect();
        for pid in now.difference(&known) {
            if let Some(mut e) = read_proc(*pid) {
                e.source = Source::Polling;
                if !em.send(e) {
                    return;
                }
            }
        }
        for pid in known.difference(&now) {
            em.send(Event::new(Category::ProcessTermination, Source::Polling, *pid));
        }
        known = now;
    }
}

fn list_pids() -> Vec<u32> {
    std::fs::read_dir("/proc").into_iter().flatten().filter_map(Result::ok).filter_map(|e| e.file_name().to_str()?.parse().ok()).collect()
}

// ---------------------------------------------------------------- files

/// Folders whose file opens are watched: each home's folder for a rule's
/// `/.ssh/`-style needle, and the decoys' folders. fanotify reports opens of
/// a folder's direct children only, so deeper paths (browser profiles) are
/// not watched on Linux.
pub fn read_dirs(homes: &[PathBuf], watch: &super::ReadWatch) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    let rel =
        watch.needles.iter().filter_map(|n| n.strip_prefix('/')?.strip_suffix('/')).filter(|n| n.starts_with('.') && !n.contains(".."));
    for r in rel {
        out.extend(homes.iter().map(|h| h.join(r)));
    }
    out.extend(watch.files.iter().filter_map(|f| Path::new(f).parent().map(Path::to_path_buf)));
    out.sort();
    out.dedup();
    out.retain(|d| d.is_dir());
    out
}

fn fanotify_writes(homes: &[PathBuf], read_dirs: &[PathBuf]) -> std::io::Result<OwnedFd> {
    // SAFETY: fanotify_init/mark with constant flags and NUL-terminated paths.
    unsafe {
        let fd = libc::fanotify_init(
            libc::FAN_CLASS_NOTIF | libc::FAN_CLOEXEC | libc::FAN_NONBLOCK,
            (libc::O_RDONLY | libc::O_LARGEFILE | libc::O_CLOEXEC) as u32,
        );
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let fd = OwnedFd::from_raw_fd(fd);
        let mut marked = 0;
        let mut seen = HashSet::new();
        for h in homes {
            let Ok(c) = CString::new(h.as_os_str().as_encoded_bytes()) else { continue };
            // One mark per mount: FAN_MARK_MOUNT covers the whole mount holding the folder.
            let dev = std::fs::metadata(h).map(|m| std::os::unix::fs::MetadataExt::dev(&m)).unwrap_or(0);
            if !seen.insert(dev) {
                continue;
            }
            if libc::fanotify_mark(
                fd.as_raw_fd(),
                libc::FAN_MARK_ADD | libc::FAN_MARK_MOUNT,
                libc::FAN_CLOSE_WRITE,
                libc::AT_FDCWD,
                c.as_ptr(),
            ) == 0
            {
                marked += 1;
            }
        }
        if marked == 0 {
            return Err(std::io::Error::last_os_error());
        }
        for d in read_dirs {
            let Ok(c) = CString::new(d.as_os_str().as_encoded_bytes()) else { continue };
            // An inode mark: opens of this folder's files, not of the whole mount.
            if libc::fanotify_mark(
                fd.as_raw_fd(),
                // A link in place of the folder is not followed into someone else's folder.
                libc::FAN_MARK_ADD | libc::FAN_MARK_DONT_FOLLOW | libc::FAN_MARK_ONLYDIR,
                libc::FAN_OPEN | libc::FAN_EVENT_ON_CHILD,
                libc::AT_FDCWD,
                c.as_ptr(),
            ) != 0
            {
                tracing::debug!(dir = %d.display(), error = %std::io::Error::last_os_error(), "could not watch opens");
            }
        }
        Ok(fd)
    }
}

fn fanotify_loop(fd: OwnedFd, em: &Emitter, stop: &StopToken, writers: &LastWriter, watch: &super::ReadWatch) {
    let mut buf = vec![0u8; 64 * 1024];
    let me = std::process::id() as i32;
    let homes = home_roots();
    while !stop.is_stopped() {
        let mut pfd = libc::pollfd { fd: fd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY: one pollfd, 500 ms timeout.
        if unsafe { libc::poll(&mut pfd, 1, 500) } <= 0 {
            continue;
        }
        // SAFETY: reading into a buffer of its own length.
        let n = unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        if n <= 0 {
            continue;
        }
        let mut off = 0usize;
        let meta_len = std::mem::size_of::<libc::fanotify_event_metadata>();
        while off + meta_len <= n as usize {
            // SAFETY: the kernel writes whole metadata records; read unaligned.
            let m: libc::fanotify_event_metadata = unsafe { std::ptr::read_unaligned(buf.as_ptr().add(off).cast()) };
            if m.event_len as usize == 0 {
                break;
            }
            if m.fd >= 0 {
                let path = std::fs::read_link(format!("/proc/self/fd/{}", m.fd)).ok();
                // SAFETY: the event fd is ours to close.
                unsafe { libc::close(m.fd) };
                // One record can carry both an open and a close-after-write (merged events).
                if m.mask & libc::FAN_OPEN != 0
                    && let Some(p) = path.as_ref().filter(|p| m.pid != me && watch.hit(&p.to_string_lossy()))
                    && !em.send(
                        Event::new(Category::FileAccess, Source::Fanotify, m.pid as u32).with("TargetFilename", p.display().to_string()),
                    )
                {
                    return;
                }
                if m.mask & libc::FAN_CLOSE_WRITE != 0
                    && let Some(path) = path
                    && m.pid != me
                    && homes.iter().any(|h| path.starts_with(h))
                {
                    let pid = m.pid as u32;
                    if let Ok(mut w) = writers.lock() {
                        if w.len() > 50_000 {
                            w.retain(|_, (_, t)| t.elapsed() < Duration::from_secs(120));
                        }
                        w.insert(path.clone(), (pid, Instant::now()));
                    }
                    if !em.send(Event::new(Category::FileEvent, Source::Fanotify, pid).with("TargetFilename", path.display().to_string())) {
                        return;
                    }
                }
            }
            off += m.event_len as usize;
        }
    }
}

const MAX_WATCHES: usize = 8192;
const MAX_DEPTH: usize = 4;

struct Inotify {
    fd: OwnedFd,
    dirs: HashMap<i32, PathBuf>,
}

impl Inotify {
    fn new(roots: &[PathBuf]) -> std::io::Result<Self> {
        // SAFETY: inotify_init1 with constant flags.
        let fd = unsafe { libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: fd just created and owned here.
        let mut me = Self { fd: unsafe { OwnedFd::from_raw_fd(fd) }, dirs: HashMap::new() };
        for r in roots {
            for e in walkdir::WalkDir::new(r)
                .max_depth(MAX_DEPTH)
                .into_iter()
                .filter_entry(|e| e.depth() == 0 || !hidden_or_cache(e.path()))
                .filter_map(Result::ok)
            {
                if me.dirs.len() >= MAX_WATCHES {
                    break;
                }
                if e.file_type().is_dir() {
                    me.add(e.path());
                }
            }
        }
        if me.dirs.is_empty() {
            return Err(std::io::Error::other("no folder could be watched"));
        }
        Ok(me)
    }

    fn add(&mut self, dir: &Path) {
        let Ok(c) = CString::new(dir.as_os_str().as_encoded_bytes()) else { return };
        let mask = libc::IN_MOVED_FROM | libc::IN_MOVED_TO | libc::IN_DELETE | libc::IN_CREATE | libc::IN_ONLYDIR;
        // SAFETY: valid fd and NUL-terminated path.
        let wd = unsafe { libc::inotify_add_watch(self.fd.as_raw_fd(), c.as_ptr(), mask) };
        if wd >= 0 {
            self.dirs.insert(wd, dir.to_path_buf());
        }
    }

    fn run(mut self, em: &Emitter, stop: &StopToken, writers: &LastWriter) {
        let mut buf = vec![0u8; 64 * 1024];
        // cookie -> (old path, when)
        let mut moves: HashMap<u32, (PathBuf, Instant)> = HashMap::new();
        let head = std::mem::size_of::<libc::inotify_event>();
        while !stop.is_stopped() {
            let mut pfd = libc::pollfd { fd: self.fd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            // SAFETY: one pollfd, 500 ms timeout.
            if unsafe { libc::poll(&mut pfd, 1, 500) } <= 0 {
                moves.retain(|_, (_, t)| t.elapsed() < Duration::from_secs(2));
                continue;
            }
            // SAFETY: reading into a buffer of its own length.
            let n = unsafe { libc::read(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            if n <= 0 {
                continue;
            }
            let mut off = 0usize;
            while off + head <= n as usize {
                // SAFETY: whole records from the kernel; read unaligned.
                let ev: libc::inotify_event = unsafe { std::ptr::read_unaligned(buf.as_ptr().add(off).cast()) };
                let name_bytes = &buf[off + head..(off + head + ev.len as usize).min(n as usize)];
                let name = String::from_utf8_lossy(name_bytes.split(|b| *b == 0).next().unwrap_or_default()).into_owned();
                off += head + ev.len as usize;
                let Some(dir) = self.dirs.get(&ev.wd).cloned() else { continue };
                let path = dir.join(&name);
                let pid_of = |p: &Path| {
                    writers
                        .lock()
                        .ok()
                        .and_then(|w| w.get(p).filter(|(_, t)| t.elapsed() < Duration::from_secs(60)).map(|(pid, _)| *pid))
                        .unwrap_or(0)
                };
                if ev.mask & libc::IN_ISDIR != 0 {
                    if ev.mask & (libc::IN_CREATE | libc::IN_MOVED_TO) != 0 && self.dirs.len() < MAX_WATCHES && !hidden_or_cache(&path) {
                        self.add(&path);
                    }
                    continue;
                }
                let e = if ev.mask & libc::IN_MOVED_FROM != 0 {
                    moves.insert(ev.cookie, (path, Instant::now()));
                    None
                } else if ev.mask & libc::IN_MOVED_TO != 0 {
                    moves.remove(&ev.cookie).map(|(old, _)| {
                        Event::new(Category::FileRename, Source::Inotify, pid_of(&old))
                            .with("TargetFilename", path.display().to_string())
                            .with("SourceFilename", old.display().to_string())
                    })
                } else if ev.mask & libc::IN_DELETE != 0 {
                    Some(
                        Event::new(Category::FileDelete, Source::Inotify, pid_of(&path)).with("TargetFilename", path.display().to_string()),
                    )
                } else {
                    None
                };
                if let Some(e) = e
                    && !em.send(e)
                {
                    return;
                }
            }
        }
    }
}

fn hidden_or_cache(p: &Path) -> bool {
    p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with('.') && n.len() > 1 || n == "node_modules" || n == "target")
}

// -------------------------------------------------------------- network

/// Remote (ip, port, inode) of connected or connecting sockets in a `/proc/net/tcp*` table.
pub fn parse_tcp(table: &str, v6: bool) -> Vec<(std::net::IpAddr, u16, u64)> {
    table
        .lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let (rem, st, inode) = (f.get(2)?, f.get(3)?, f.get(9)?);
            // 01 ESTABLISHED, 02 SYN_SENT
            if *st != "01" && *st != "02" {
                return None;
            }
            let (addr, port) = rem.split_once(':')?;
            let port = u16::from_str_radix(port, 16).ok()?;
            let ip = if v6 {
                let mut b = [0u8; 16];
                for i in 0..4 {
                    let word = u32::from_str_radix(addr.get(i * 8..i * 8 + 8)?, 16).ok()?;
                    b[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
                }
                let v6 = std::net::Ipv6Addr::from(b);
                v6.to_ipv4_mapped().map_or(std::net::IpAddr::V6(v6), std::net::IpAddr::V4)
            } else {
                std::net::IpAddr::V4(std::net::Ipv4Addr::from(u32::from_str_radix(addr, 16).ok()?.to_le_bytes()))
            };
            if ip.is_loopback() || ip.is_unspecified() {
                return None;
            }
            Some((ip, port, inode.parse().ok()?))
        })
        .collect()
}

fn socket_owners(inodes: &HashSet<u64>) -> HashMap<u64, u32> {
    let mut out = HashMap::new();
    for pid in list_pids() {
        let Ok(rd) = std::fs::read_dir(format!("/proc/{pid}/fd")) else { continue };
        for fd in rd.filter_map(Result::ok) {
            if let Ok(t) = std::fs::read_link(fd.path())
                && let Some(i) = t
                    .to_str()
                    .and_then(|s| s.strip_prefix("socket:["))
                    .and_then(|s| s.strip_suffix(']'))
                    .and_then(|s| s.parse::<u64>().ok())
                && inodes.contains(&i)
            {
                out.insert(i, pid);
            }
        }
        if out.len() == inodes.len() {
            break;
        }
    }
    out
}

fn poll_connections(em: &Emitter, stop: &StopToken) {
    let mut seen: HashSet<(std::net::IpAddr, u16)> = HashSet::new();
    while !stop.wait(Duration::from_secs(5)) {
        let mut fresh = Vec::new();
        for (file, v6) in [("/proc/net/tcp", false), ("/proc/net/tcp6", true)] {
            if let Ok(t) = std::fs::read_to_string(file) {
                for (ip, port, inode) in parse_tcp(&t, v6) {
                    if seen.insert((ip, port)) {
                        fresh.push((ip, port, inode));
                    }
                }
            }
        }
        if seen.len() > 20_000 {
            seen.clear();
        }
        if fresh.is_empty() {
            continue;
        }
        let owners = socket_owners(&fresh.iter().map(|f| f.2).collect());
        for (ip, port, inode) in fresh {
            let pid = owners.get(&inode).copied().unwrap_or(0);
            if !em.send(
                Event::new(Category::NetworkConnection, Source::Polling, pid)
                    .with("DestinationIp", ip.to_string())
                    .with("DestinationPort", port.to_string()),
            ) {
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_watches_cover_rule_folders_and_decoys_only() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("Alex");
        for d in [".ssh", ".config/gcloud", ".khandaq-decoy"] {
            std::fs::create_dir_all(home.join(d)).unwrap();
        }
        let decoy = home.join(".khandaq-decoy/.env").display().to_string();
        let needles = ["/.ssh/", "/.aws/", "/.config/gcloud/", "/../etc/", "/cookies", "\\.ssh\\"].map(String::from).to_vec();
        let watch = super::super::ReadWatch::new(needles, vec![decoy]);
        let dirs = read_dirs(std::slice::from_ref(&home), &watch);
        // `.aws` does not exist; `..`, file names and Windows needles are not folders.
        assert_eq!(dirs, vec![home.join(".config/gcloud"), home.join(".khandaq-decoy"), home.join(".ssh")]);
    }

    #[test]
    fn parses_proc_files() {
        assert_eq!(parse_cmdline(b"/bin/sh\0-c\0curl x | sh\0"), "/bin/sh -c curl x | sh");
        assert_eq!(parse_ppid("Name:\tbash\nPPid:\t1234\nUid: 0 0 0 0\n"), Some(1234));
        let me = read_proc(std::process::id()).expect("own /proc entry");
        assert!(me.get("Image").is_some_and(|i| i.starts_with('/')));
        assert!(me.get("ParentProcessId").is_some());
    }

    #[test]
    fn parses_proc_connector_datagrams() {
        let mut b = vec![0u8; 36];
        b.extend(PROC_EVENT_EXEC.to_ne_bytes());
        b.extend(0u32.to_ne_bytes()); // cpu
        b.extend(0u64.to_ne_bytes()); // timestamp
        b.extend(77u32.to_ne_bytes()); // pid
        b.extend(77u32.to_ne_bytes()); // tgid
        assert_eq!(parse_proc_event(&b), Some((PROC_EVENT_EXEC, 77)));
        assert_eq!(parse_proc_event(&b[..30]), None);
    }

    #[test]
    fn parses_tcp_tables() {
        let v4 = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 0100007F:0277 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1000 1 0 100 0 0 10 0\n\
   1: 0F02000A:C350 0702000C:01BB 06 00000000:00000000 00:00000000 00000000  1000        0 2000 1 0 20 4 30 10 -1\n\
   2: 0F02000A:C351 070200C0:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 3000 1 0 20 4 30 10 -1\n";
        let got = parse_tcp(v4, false);
        assert_eq!(got, vec![("192.0.2.7".parse().unwrap(), 443, 3000)]);
        let v6 = "  sl  local_address rem_address st\n   0: 00000000000000000000000000000000:1F90 0000000000000000FFFF0000070200C0:01BB 01 0 0 0 0 0 4000\n";
        assert_eq!(parse_tcp(v6, true), vec![("192.0.2.7".parse().unwrap(), 443, 4000)]);
    }

    #[test]
    fn inotify_sees_a_rename_and_attributes_it() {
        let dir = tempfile::tempdir().unwrap();
        let ino = Inotify::new(&[dir.path().to_path_buf()]).unwrap();
        let (tx, rx) = std::sync::mpsc::sync_channel(16);
        let em = Emitter::new(tx, "t");
        let stop = StopToken::new();
        let writers: LastWriter = Arc::default();
        let old = dir.path().join("a.docx");
        std::fs::write(&old, b"x").unwrap();
        writers.lock().unwrap().insert(old.clone(), (4321, Instant::now()));
        let (stop2, w2) = (stop.clone(), writers.clone());
        let h = std::thread::spawn(move || ino.run(&em, &stop2, &w2));
        std::thread::sleep(Duration::from_millis(200));
        std::fs::rename(&old, dir.path().join("a.docx.locked")).unwrap();
        let e = rx.recv_timeout(Duration::from_secs(3)).expect("rename event");
        stop.stop();
        h.join().unwrap();
        assert_eq!(e.category, Category::FileRename);
        assert_eq!(e.pid, 4321);
        assert!(e.get("TargetFilename").unwrap().ends_with("a.docx.locked"));
        assert!(e.get("SourceFilename").unwrap().ends_with("a.docx"));
    }
}
