//! Unix transport: the Unix domain socket `/run/khandaq/khandaq.sock` on Linux,
//! `/private/var/run/khandaq/khandaq.sock` on macOS.
//!
//! Security: the socket is mode 0660, owned by the agent's user (root) and the
//! `khandaq` group when that group exists. Connecting needs write access to
//! the socket, so only root and members of `khandaq` can query the agent. The
//! socket's directory is created 0755 (systemd's `RuntimeDirectory=` does the
//! same), so other users cannot plant a rival socket there. On startup the
//! agent removes a stale socket left by a crash and never replaces anything
//! that is not a socket. If another process answers on the socket, the agent
//! keeps scanning, retries with backoff and reports `agent.ipc.endpoint`.
//!
//! Approving changes additionally needs root or group `khandaq-admin` (see
//! `acl`); such users must also be in `khandaq` to open the socket at all.
//!
//! `KHANDAQ_SOCKET` overrides the path for both the agent and its clients
//! (for running unprivileged in development).
//!
//! Each connection's reads and writes share one deadline (`ipc::Deadline`):
//! the socket timeout is re-armed with the time left before every call, so
//! trickling a byte at a time does not extend it.

use std::io::{self, Read, Write};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use khandaq_core::agent_link::{self, Trust};

use super::{Deadline, Listener};

pub const DEFAULT_SOCKET: &str = khandaq_core::agent_link::DEFAULT_ENDPOINT;
/// Members of this group may query the agent.
pub const GROUP: &str = "khandaq";
/// Per-call socket timeout until `ipc` sets the connection's deadline.
const CLIENT_TIMEOUT: Duration = Duration::from_secs(10);

pub fn socket_path() -> PathBuf {
    std::env::var_os("KHANDAQ_SOCKET").map_or_else(|| PathBuf::from(DEFAULT_SOCKET), PathBuf::from)
}

/// Where clients connect, for messages.
pub fn endpoint() -> String {
    socket_path().display().to_string()
}

/// Sends one request to the running agent (verified to be root, or this
/// account when `KHANDAQ_SOCKET` is set) and returns its JSON reply.
pub fn request(req: &str) -> io::Result<String> {
    let endpoint = endpoint();
    let stream = agent_link::connect(&endpoint, Trust::for_endpoint(&endpoint))?;
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    super::request_over(stream, req)
}

pub struct Server {
    listener: UnixListener,
}

impl Server {
    pub fn bind() -> io::Result<Self> {
        let path = socket_path();
        if let Some(dir) = path.parent()
            && !dir.exists()
        {
            std::fs::create_dir_all(dir).and_then(|()| std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755))).map_err(
                |e| io::Error::new(e.kind(), format!("cannot create {}: {e} (run as root, or set KHANDAQ_SOCKET)", dir.display())),
            )?;
        }
        clear_stale(&path)?;
        let listener = UnixListener::bind(&path).map_err(|e| io::Error::new(e.kind(), format!("cannot bind {}: {e}", path.display())))?;
        restrict(&path)?;
        Ok(Self { listener })
    }
}

/// A connected client with a deadline shared by all its reads and writes.
pub struct Conn {
    stream: UnixStream,
    deadline: Option<Instant>,
}

impl Conn {
    /// The time left, or `TimedOut` once the deadline has passed.
    fn left(&self) -> io::Result<Option<Duration>> {
        match self.deadline {
            None => Ok(None),
            Some(at) => {
                let left = at.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "IPC client deadline passed"));
                }
                Ok(Some(left))
            }
        }
    }
}

impl Deadline for Conn {
    fn set_deadline(&mut self, at: Instant) -> io::Result<()> {
        self.deadline = Some(at);
        Ok(())
    }
}

/// `WouldBlock` is how a socket timeout surfaces; report it as `TimedOut`.
fn timed_out(e: io::Error) -> io::Error {
    if e.kind() == io::ErrorKind::WouldBlock { io::Error::new(io::ErrorKind::TimedOut, "IPC client deadline passed") } else { e }
}

impl Read for Conn {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(left) = self.left()? {
            self.stream.set_read_timeout(Some(left))?;
        }
        self.stream.read(buf).map_err(timed_out)
    }
}

impl Write for Conn {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Some(left) = self.left()? {
            self.stream.set_write_timeout(Some(left))?;
        }
        self.stream.write(buf).map_err(timed_out)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

impl Listener for Server {
    type Conn = Conn;

    fn accept(&mut self) -> io::Result<Option<Conn>> {
        match self.listener.accept() {
            Ok((stream, _)) => {
                stream.set_read_timeout(Some(CLIENT_TIMEOUT))?;
                stream.set_write_timeout(Some(CLIENT_TIMEOUT))?;
                Ok(Some(Conn { stream, deadline: None }))
            }
            Err(e) => {
                // Usually EMFILE or ECONNABORTED; back off instead of spinning.
                tracing::debug!(error = %e, "socket accept failed");
                std::thread::sleep(Duration::from_millis(100));
                Ok(None)
            }
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn peer(conn: &Conn) -> crate::acl::Peer {
        crate::acl::peer_of_socket(&conn.stream)
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    fn peer(_conn: &Conn) -> crate::acl::Peer {
        crate::acl::Peer::default()
    }
}

/// Removes the socket left behind by an agent that is no longer running.
fn clear_stale(path: &Path) -> io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
        Ok(meta) if !meta.file_type().is_socket() => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("{} exists and is not a socket; refusing to replace it", path.display()),
        )),
        Ok(_) if UnixStream::connect(path).is_ok() => {
            Err(io::Error::new(io::ErrorKind::AddrInUse, format!("another agent is already listening on {}", path.display())))
        }
        Ok(_) => std::fs::remove_file(path),
    }
}

/// Mode 0660 and group `khandaq`, so desktop users in that group can connect.
fn restrict(path: &Path) -> io::Result<()> {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
    match group_id(GROUP) {
        Some(gid) => {
            if let Err(e) = std::os::unix::fs::chown(path, None, Some(gid)) {
                tracing::warn!(error = %e, "could not give the IPC socket to group {GROUP}; only its owner can query the agent");
            }
        }
        None => tracing::warn!(
            "group {GROUP} does not exist; only root can query the agent (create it with `groupadd --system {GROUP}` and add desktop users to it)"
        ),
    }
    Ok(())
}

/// Looks a group up through NSS (`getgrnam_r`).
pub fn group_id(name: &str) -> Option<u32> {
    let name = std::ffi::CString::new(name).ok()?;
    let mut buf = vec![0 as libc::c_char; 4096];
    loop {
        let mut grp: libc::group = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::group = std::ptr::null_mut();
        let rc = unsafe { libc::getgrnam_r(name.as_ptr(), &mut grp, buf.as_mut_ptr(), buf.len(), &mut result) };
        if rc == libc::ERANGE && buf.len() < 1 << 20 {
            buf.resize(buf.len() * 2, 0);
            continue;
        }
        return (rc == 0 && !result.is_null()).then_some(grp.gr_gid);
    }
}

/// Removes the socket at shutdown so clients see "not running" straight away.
pub fn remove_socket() {
    let path = socket_path();
    if std::fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_socket()) {
        let _ = std::fs::remove_file(path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Trickling one byte at a time does not stretch the deadline: the whole
    /// request must arrive in time.
    #[test]
    fn trickling_clients_hit_the_overall_deadline() {
        let (server, mut client) = UnixStream::pair().unwrap();
        let mut conn = Conn { stream: server, deadline: None };
        conn.set_deadline(Instant::now() + Duration::from_millis(300)).unwrap();
        let writer = std::thread::spawn(move || {
            for _ in 0..20 {
                if client.write_all(b"x").is_err() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        });
        let started = Instant::now();
        let mut buf = [0u8; 1];
        let err = loop {
            match conn.read(&mut buf) {
                Ok(0) => panic!("the client never closes before the deadline"),
                Ok(_) => continue,
                Err(e) => break e,
            }
        };
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_millis(900), "took {:?}", started.elapsed());
        drop(conn);
        writer.join().unwrap();
    }

    #[test]
    fn root_group_resolves_and_nonsense_does_not() {
        // gid 0 is "wheel" on macOS.
        let root_group = if cfg!(target_os = "macos") { "wheel" } else { "root" };
        assert_eq!(group_id(root_group), Some(0));
        assert_eq!(group_id("no-such-group-khandaq-test"), None);
    }

    #[test]
    fn stale_socket_is_replaced_but_live_one_and_files_are_not() {
        let dir = std::env::temp_dir().join(format!("khandaq-ipc-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("s.sock");

        let live = UnixListener::bind(&path).unwrap();
        assert_eq!(clear_stale(&path).unwrap_err().kind(), io::ErrorKind::AddrInUse);
        drop(live); // the file stays behind, like after a crash
        clear_stale(&path).unwrap();
        assert!(!path.exists());

        std::fs::write(&path, b"not a socket").unwrap();
        assert_eq!(clear_stale(&path).unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
