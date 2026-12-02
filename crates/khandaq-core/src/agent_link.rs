//! Connecting to the agent's local endpoint and checking that the server on
//! the other end really is the agent, for every client (tray, app, CLI,
//! `khandaq-agent status`).
//!
//! The pipe name `\\.\pipe\khandaq` is not reserved: any user can create it
//! first, for example at boot or while the service restarts, and would then
//! answer every client with made-up "Safe" reports and receive the
//! administrator's approvals. So after connecting, the client checks who the
//! server is and refuses to talk to anyone else ([`UNVERIFIED`]):
//!
//! - Windows: `GetNamedPipeServerProcessId`, then either that process is the
//!   one the service manager started for the `Khandaq` service (readable by
//!   every user) or its token user is LocalSystem (S-1-5-18; readable only by
//!   administrators, since SYSTEM processes cannot be opened by other users).
//! - Linux: the socket peer's `SO_PEERCRED` uid is 0.
//!
//! When `KHANDAQ_SOCKET` points a client at another endpoint (development,
//! tests), a server running as the client's own account is also accepted:
//! that account could change the client anyway, so nothing is gained by
//! impersonating the agent to it.

use std::fmt;
use std::io;

/// What clients show when the server is not the agent.
pub const UNVERIFIED: &str = "Al-Khandaq can't verify the agent";

/// The Windows service name the agent is installed under.
pub const WINDOWS_SERVICE: &str = "Khandaq";

#[cfg(windows)]
pub const DEFAULT_ENDPOINT: &str = r"\\.\pipe\khandaq";
/// macOS has no `/run`; `/var` is a symlink to `/private/var`, so the real path is used.
#[cfg(target_os = "macos")]
pub const DEFAULT_ENDPOINT: &str = "/private/var/run/khandaq/khandaq.sock";
#[cfg(all(unix, not(target_os = "macos")))]
pub const DEFAULT_ENDPOINT: &str = "/run/khandaq/khandaq.sock";

/// `KHANDAQ_SOCKET`, or the default endpoint.
pub fn endpoint() -> String {
    std::env::var("KHANDAQ_SOCKET").unwrap_or_else(|_| DEFAULT_ENDPOINT.into())
}

/// Which servers a client accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trust {
    /// Only the agent service (SYSTEM or root).
    Service,
    /// The agent service, or a server running as the client's own account.
    ServiceOrSelf,
}

impl Trust {
    /// [`Trust::Service`] for the default endpoint, [`Trust::ServiceOrSelf`]
    /// for one the user chose with `KHANDAQ_SOCKET`.
    pub fn for_endpoint(endpoint: &str) -> Self {
        if endpoint == DEFAULT_ENDPOINT { Trust::Service } else { Trust::ServiceOrSelf }
    }
}

/// Who runs the server, as far as the client could tell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Server {
    /// The agent service: SYSTEM, the `Khandaq` service process, or root.
    Service,
    /// The client's own account.
    SameAccount,
    /// Someone else, or it could not be determined.
    Other,
}

/// The decision: fail closed on anything but the service, plus the client's
/// own account when the endpoint was overridden.
pub fn trusted(server: Server, trust: Trust) -> bool {
    match server {
        Server::Service => true,
        Server::SameAccount => trust == Trust::ServiceOrSelf,
        Server::Other => false,
    }
}

/// The error behind an [`io::Error`] of kind `PermissionDenied` when the
/// server failed verification.
#[derive(Debug)]
pub struct Unverified {
    pub detail: String,
}

impl fmt::Display for Unverified {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{UNVERIFIED} ({})", self.detail)
    }
}

impl std::error::Error for Unverified {}

/// Is `e` a failed server verification (as opposed to "not running")?
pub fn is_unverified(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|inner| inner.is::<Unverified>())
}

fn unverified(detail: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, Unverified { detail: detail.into() })
}

/// Fails with an [`Unverified`] error unless `server` is acceptable.
fn check(server: Server, trust: Trust, what: impl FnOnce() -> String) -> io::Result<()> {
    if trusted(server, trust) { Ok(()) } else { Err(unverified(what())) }
}

/// A verified connection to the agent.
#[cfg(windows)]
pub type Stream = std::fs::File;

/// SECURITY_IDENTIFICATION: the agent may read who the caller is, not act as them.
#[cfg(windows)]
pub const CLIENT_SECURITY_QOS: u32 = 0x0001_0000;
#[cfg(unix)]
pub type Stream = std::os::unix::net::UnixStream;

/// Connects to `endpoint` and verifies the server against `trust`.
#[cfg(windows)]
pub fn connect(endpoint: &str, trust: Trust) -> io::Result<Stream> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;

    // FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE:
    // exactly what the agent's pipe DACL grants interactive users.
    const CLIENT_ACCESS: u32 = 0x0010_0083;
    const ERROR_PIPE_BUSY: i32 = 231;

    let mut attempt = 0;
    let file = loop {
        match std::fs::OpenOptions::new().access_mode(CLIENT_ACCESS).security_qos_flags(CLIENT_SECURITY_QOS).open(endpoint) {
            Ok(f) => break f,
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) && attempt < 10 => {
                attempt += 1;
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Err(e) => return Err(e),
        }
    };
    let (server, pid) = win::server_of_pipe(windows::Win32::Foundation::HANDLE(file.as_raw_handle()));
    check(server, trust, || match pid {
        Some(pid) => format!("{endpoint} is served by process {pid}, which is not the Al-Khandaq service"),
        None => format!("cannot tell which process serves {endpoint}"),
    })?;
    Ok(file)
}

/// Connects to `endpoint` and verifies the server against `trust`.
#[cfg(unix)]
pub fn connect(endpoint: &str, trust: Trust) -> io::Result<Stream> {
    let stream = std::os::unix::net::UnixStream::connect(endpoint)?;
    let uid = peer_uid(&stream);
    // SAFETY: plain getter.
    let own = unsafe { libc::geteuid() };
    check(server_of_uid(uid, own), trust, || match uid {
        Some(uid) => format!("{endpoint} is served by uid {uid}, not root"),
        None => format!("cannot tell who serves {endpoint}"),
    })?;
    Ok(stream)
}

/// Classifies the socket peer's uid.
#[cfg(unix)]
pub fn server_of_uid(uid: Option<u32>, own: u32) -> Server {
    match uid {
        Some(0) => Server::Service,
        Some(u) if u == own => Server::SameAccount,
        _ => Server::Other,
    }
}

#[cfg(target_os = "linux")]
fn peer_uid(stream: &std::os::unix::net::UnixStream) -> Option<u32> {
    use std::os::fd::AsRawFd;

    let mut cred = libc::ucred { pid: 0, uid: u32::MAX, gid: u32::MAX };
    let mut len = size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: valid fd and an out-buffer of the size passed.
    let rc = unsafe { libc::getsockopt(stream.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, (&raw mut cred).cast(), &mut len) };
    (rc == 0).then_some(cred.uid)
}

#[cfg(all(unix, not(target_os = "linux")))]
fn peer_uid(stream: &std::os::unix::net::UnixStream) -> Option<u32> {
    use std::os::fd::AsRawFd;

    let (mut uid, mut gid) = (u32::MAX, u32::MAX);
    // SAFETY: valid fd and out-pointers.
    let rc = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) };
    (rc == 0).then_some(uid)
}

#[cfg(windows)]
mod win {
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{EqualSid, GetTokenInformation, IsWellKnownSid, TOKEN_QUERY, TOKEN_USER, TokenUser, WinLocalSystemSid};
    use windows::Win32::System::Pipes::GetNamedPipeServerProcessId;
    use windows::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_HANDLE, SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO,
        SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_STATUS_PROCESS,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION};
    use windows::core::HSTRING;

    use super::{Server, WINDOWS_SERVICE};

    struct Handle(HANDLE);
    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: we own the handle.
            let _ = unsafe { CloseHandle(self.0) };
        }
    }

    struct ServiceHandle(SC_HANDLE);
    impl Drop for ServiceHandle {
        fn drop(&mut self) {
            // SAFETY: we own the handle.
            let _ = unsafe { CloseServiceHandle(self.0) };
        }
    }

    /// Who serves `pipe`, and the server's PID when known.
    pub fn server_of_pipe(pipe: HANDLE) -> (Server, Option<u32>) {
        let mut pid = 0u32;
        // SAFETY: valid pipe handle and out-pointer.
        if unsafe { GetNamedPipeServerProcessId(pipe, &mut pid) }.is_err() || pid == 0 {
            return (Server::Other, None);
        }
        if service_pid() == Some(pid) {
            return (Server::Service, Some(pid));
        }
        (server_of_process(pid), Some(pid))
    }

    /// The PID of the running `Khandaq` service, from the service manager.
    /// Every authenticated user may query a service's status.
    fn service_pid() -> Option<u32> {
        // SAFETY: plain calls; handles are closed by the guards.
        unsafe {
            let scm = ServiceHandle(OpenSCManagerW(None, None, SC_MANAGER_CONNECT).ok()?);
            let svc = ServiceHandle(OpenServiceW(scm.0, &HSTRING::from(WINDOWS_SERVICE), SERVICE_QUERY_STATUS).ok()?);
            let mut status = SERVICE_STATUS_PROCESS::default();
            let mut needed = 0u32;
            let buf = std::slice::from_raw_parts_mut((&raw mut status).cast::<u8>(), size_of::<SERVICE_STATUS_PROCESS>());
            QueryServiceStatusEx(svc.0, SC_STATUS_PROCESS_INFO, Some(buf), &mut needed).ok()?;
            (status.dwCurrentState == SERVICE_RUNNING && status.dwProcessId != 0).then_some(status.dwProcessId)
        }
    }

    /// LocalSystem, the caller's own account, or neither. Opening a SYSTEM
    /// process needs administrator rights, so for standard users this is
    /// `Other` unless the server runs as themselves.
    fn server_of_process(pid: u32) -> Server {
        // SAFETY: handles are closed by the guards; buffers are sized by the API.
        unsafe {
            let Ok(process) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else { return Server::Other };
            let process = Handle(process);
            let Some(token) = open_token(process.0) else { return Server::Other };
            let Some(user) = token_user(token.0) else { return Server::Other };
            let sid = (*(user.as_ptr() as *const TOKEN_USER)).User.Sid;
            if IsWellKnownSid(sid, WinLocalSystemSid).as_bool() {
                return Server::Service;
            }
            let Some(own_token) = open_token(GetCurrentProcess()) else { return Server::Other };
            let Some(own) = token_user(own_token.0) else { return Server::Other };
            let own_sid = (*(own.as_ptr() as *const TOKEN_USER)).User.Sid;
            if EqualSid(sid, own_sid).is_ok() { Server::SameAccount } else { Server::Other }
        }
    }

    fn open_token(process: HANDLE) -> Option<Handle> {
        let mut token = HANDLE::default();
        // SAFETY: valid process handle and out-pointer.
        unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) }.ok()?;
        Some(Handle(token))
    }

    /// `TokenUser` into an 8-byte aligned buffer.
    fn token_user(token: HANDLE) -> Option<Vec<u64>> {
        let mut len = 0u32;
        // SAFETY: size query, then a buffer of that size.
        let _ = unsafe { GetTokenInformation(token, TokenUser, None, 0, &mut len) };
        if len == 0 {
            return None;
        }
        let mut buf = vec![0u64; (len as usize).div_ceil(8)];
        unsafe { GetTokenInformation(token, TokenUser, Some(buf.as_mut_ptr().cast()), len, &mut len) }.ok()?;
        Some(buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_service_is_trusted_on_the_default_endpoint() {
        assert_eq!(Trust::for_endpoint(DEFAULT_ENDPOINT), Trust::Service);
        assert!(trusted(Server::Service, Trust::Service));
        assert!(!trusted(Server::SameAccount, Trust::Service));
        assert!(!trusted(Server::Other, Trust::Service));
    }

    #[test]
    fn an_overridden_endpoint_also_accepts_the_own_account() {
        let trust = Trust::for_endpoint("/tmp/dev.sock");
        assert_eq!(trust, Trust::ServiceOrSelf);
        assert!(trusted(Server::Service, trust));
        assert!(trusted(Server::SameAccount, trust));
        assert!(!trusted(Server::Other, trust));
    }

    #[test]
    fn unverified_errors_are_recognisable() {
        let e = unverified("process 4 is not the service");
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
        assert!(is_unverified(&e));
        assert!(e.to_string().starts_with(UNVERIFIED));
        assert!(!is_unverified(&io::Error::new(io::ErrorKind::PermissionDenied, "access denied")));
    }

    #[cfg(unix)]
    #[test]
    fn socket_peers_are_classified_by_uid() {
        assert_eq!(server_of_uid(Some(0), 1000), Server::Service);
        assert_eq!(server_of_uid(Some(1000), 1000), Server::SameAccount);
        assert_eq!(server_of_uid(Some(1001), 1000), Server::Other);
        assert_eq!(server_of_uid(None, 1000), Server::Other);
    }

    /// A server run by another account is refused on the default endpoint
    /// but a same-account one is accepted on an overridden endpoint.
    #[cfg(unix)]
    #[test]
    fn a_same_account_socket_is_refused_unless_overridden() {
        let dir = std::env::temp_dir().join(format!("khandaq-link-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("s.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let p = path.to_str().unwrap();
        // SAFETY: plain getter.
        let root = unsafe { libc::geteuid() } == 0;
        match connect(p, Trust::Service) {
            Ok(_) => assert!(root, "a non-root server must be refused"),
            Err(e) => assert!(!root && is_unverified(&e), "{e}"),
        }
        assert!(connect(p, Trust::ServiceOrSelf).is_ok());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A pipe served by this (non-service) process is refused unless the
    /// endpoint was overridden.
    #[cfg(windows)]
    #[test]
    fn a_same_account_pipe_is_refused_unless_overridden() {
        use windows::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
        use windows::Win32::System::Pipes::{CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE, PIPE_WAIT};

        let name = format!(r"\\.\pipe\khandaq-link-test-{}", std::process::id());
        let mut pipes = Vec::new();
        for _ in 0..2 {
            // SAFETY: plain call; the handle is closed at the end of the test.
            let h = unsafe {
                CreateNamedPipeW(
                    &windows::core::HSTRING::from(&name),
                    PIPE_ACCESS_DUPLEX,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                    2,
                    4096,
                    4096,
                    0,
                    None,
                )
            };
            assert!(!h.is_invalid());
            pipes.push(h);
        }
        let err = connect(&name, Trust::Service).unwrap_err();
        assert!(is_unverified(&err), "{err}");
        assert!(connect(&name, Trust::ServiceOrSelf).is_ok());
        for h in pipes {
            let _ = unsafe { windows::Win32::Foundation::CloseHandle(h) };
        }
    }
}
