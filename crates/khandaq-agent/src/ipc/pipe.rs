//! Windows transport: the byte-mode named pipe `\\.\pipe\khandaq`.
//!
//! Security: the pipe DACL gives SYSTEM, Administrators and the pipe owner full
//! access and interactive users (IU) only read/write data, so they can talk to
//! the agent but cannot create rival instances. The first instance is created
//! with `FILE_FLAG_FIRST_PIPE_INSTANCE`, so the agent never joins a pipe
//! someone else created first; `ipc::run` then retries until the name is
//! free. Remote clients are rejected. Clients check that the server is the
//! service (`khandaq_core::agent_link`).
//!
//! Every pipe is opened for overlapped I/O, so each read and write waits at
//! most until the connection's deadline (`ipc::Deadline`) and is then
//! cancelled: a client that connects and goes quiet cannot hold its slot.

use std::io::{self, Read, Write};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::time::Instant;

use windows::Win32::Foundation::{ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_PIPE_CONNECTED, HANDLE, HLOCAL, LocalFree, WAIT_TIMEOUT};
use windows::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows::Win32::Storage::FileSystem::{
    FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, FILE_FLAGS_AND_ATTRIBUTES, PIPE_ACCESS_DUPLEX, ReadFile, WriteFile,
};
use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, GetOverlappedResultEx, OVERLAPPED};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
    PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows::Win32::System::Threading::CreateEventW;
use windows::core::{HSTRING, w};

use super::{Deadline, Listener};

/// D:P = protected DACL. 0x00100083 = FILE_READ_DATA | FILE_WRITE_DATA |
/// FILE_READ_ATTRIBUTES | SYNCHRONIZE (no FILE_CREATE_PIPE_INSTANCE).
/// S:(ML;;NW;;;ME) = explicit Medium mandatory label, no write-up: a Low
/// integrity (sandboxed) process cannot write a request, whatever the default.
pub(crate) const PIPE_SDDL: windows::core::PCWSTR = w!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)(A;;0x00100083;;;IU)S:(ML;;NW;;;ME)");

/// Where the agent listens and clients connect: `KHANDAQ_SOCKET` (a pipe
/// name, for running a second agent in console mode next to the service in
/// development and tests) or the service's pipe. The service never has it set.
pub fn endpoint() -> String {
    khandaq_core::agent_link::endpoint()
}

/// Sends one request to the running agent (verified to be the service, or
/// this account for a `KHANDAQ_SOCKET` endpoint) and returns its JSON reply.
pub fn request(req: &str) -> io::Result<String> {
    let name = endpoint();
    let trust = khandaq_core::agent_link::Trust::for_endpoint(&name);
    super::request_over(khandaq_core::agent_link::connect(&name, trust)?, req)
}

struct SecurityDescriptor(PSECURITY_DESCRIPTOR);

// The descriptor is immutable after creation and only read by CreateNamedPipeW.
unsafe impl Send for SecurityDescriptor {}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        unsafe { LocalFree(Some(HLOCAL(self.0.0))) };
    }
}

/// Owns the first pipe instance from `bind` so name squatting is detected
/// before the agent reports itself as running.
pub struct Server {
    sd: SecurityDescriptor,
    first: Option<Conn>,
}

impl Server {
    pub fn bind() -> io::Result<Self> {
        let mut psd = PSECURITY_DESCRIPTOR::default();
        unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(PIPE_SDDL, SDDL_REVISION_1, &mut psd, None) }
            .map_err(io::Error::other)?;
        let sd = SecurityDescriptor(psd);
        let first = create_instance(&sd, true).map_err(|e| {
            io::Error::new(e.kind(), format!("cannot create {} (another agent, or another program, holds it): {e}", endpoint()))
        })?;
        Ok(Self { sd, first: Some(first) })
    }
}

impl Listener for Server {
    type Conn = Conn;

    fn accept(&mut self) -> io::Result<Option<Conn>> {
        let conn = match self.first.take() {
            Some(c) => c,
            None => create_instance(&self.sd, false)?,
        };
        let mut ov = conn.overlapped();
        match unsafe { ConnectNamedPipe(conn.raw(), Some(&mut ov)) } {
            Ok(()) => {}
            Err(e) if e.code() == ERROR_PIPE_CONNECTED.to_hresult() => {}
            Err(e) if e.code() == ERROR_IO_PENDING.to_hresult() => {
                let mut n = 0;
                if let Err(e) = unsafe { GetOverlappedResult(conn.raw(), &ov, &mut n, true) } {
                    tracing::debug!(error = %e, "pipe connect failed");
                    return Ok(None);
                }
            }
            Err(e) => {
                tracing::debug!(error = %e, "pipe connect failed");
                return Ok(None);
            }
        }
        Ok(Some(conn))
    }

    fn peer(conn: &Conn) -> crate::acl::Peer {
        crate::acl::peer_of_pipe(conn.raw())
    }
}

fn create_instance(sd: &SecurityDescriptor, first: bool) -> io::Result<Conn> {
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0.0,
        bInheritHandle: false.into(),
    };
    let mut mode = FILE_FLAGS_AND_ATTRIBUTES(PIPE_ACCESS_DUPLEX.0) | FILE_FLAG_OVERLAPPED;
    if first {
        mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }
    let h = unsafe {
        CreateNamedPipeW(
            &HSTRING::from(endpoint()),
            mode,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            256 * 1024,
            4 * 1024,
            0,
            Some(&sa),
        )
    };
    if h.is_invalid() {
        return Err(io::Error::last_os_error());
    }
    let pipe = unsafe { OwnedHandle::from_raw_handle(h.0) };
    Conn::new(pipe)
}

/// A connected server end. Reads and writes are overlapped and bounded by
/// the deadline; flushing waits (within the deadline) until the client has
/// read the reply and closed its end; dropping disconnects the client.
pub struct Conn {
    pipe: OwnedHandle,
    event: OwnedHandle,
    deadline: Option<Instant>,
}

impl Conn {
    fn new(pipe: OwnedHandle) -> io::Result<Self> {
        let event = unsafe { CreateEventW(None, true, false, None) }.map_err(io::Error::other)?;
        Ok(Self { pipe, event: unsafe { OwnedHandle::from_raw_handle(event.0) }, deadline: None })
    }

    fn raw(&self) -> HANDLE {
        HANDLE(self.pipe.as_raw_handle())
    }

    fn overlapped(&self) -> OVERLAPPED {
        OVERLAPPED { hEvent: HANDLE(self.event.as_raw_handle()), ..Default::default() }
    }

    /// Milliseconds left before the deadline (`INFINITE` without one).
    fn remaining_ms(&self) -> io::Result<u32> {
        match self.deadline {
            None => Ok(u32::MAX),
            Some(at) => {
                let left = at.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "IPC client deadline passed"));
                }
                Ok(left.as_millis().clamp(1, u32::MAX as u128 - 1) as u32)
            }
        }
    }

    /// Starts one overlapped operation with `start` and waits for it until
    /// the deadline; an operation still pending then is cancelled.
    fn complete(&self, start: impl FnOnce(&mut OVERLAPPED) -> windows::core::Result<()>) -> io::Result<usize> {
        let timeout = self.remaining_ms()?;
        let mut ov = self.overlapped();
        match start(&mut ov) {
            Ok(()) => {}
            Err(e) if e.code() == ERROR_IO_PENDING.to_hresult() => {}
            Err(e) if e.code() == ERROR_BROKEN_PIPE.to_hresult() => return Ok(0),
            Err(e) => return Err(io::Error::other(e)),
        }
        let mut n = 0u32;
        match unsafe { GetOverlappedResultEx(self.raw(), &ov, &mut n, timeout, false) } {
            Ok(()) => Ok(n as usize),
            Err(e) if e.code() == ERROR_BROKEN_PIPE.to_hresult() => Ok(0),
            Err(e) if e.code() == windows::Win32::Foundation::WIN32_ERROR(WAIT_TIMEOUT.0).to_hresult() => {
                // The OVERLAPPED must outlive the operation: cancel, then wait for it.
                let _ = unsafe { CancelIoEx(self.raw(), Some(&ov)) };
                let _ = unsafe { GetOverlappedResult(self.raw(), &ov, &mut n, true) };
                Err(io::Error::new(io::ErrorKind::TimedOut, "IPC client deadline passed"))
            }
            Err(e) => Err(io::Error::other(e)),
        }
    }
}

impl Deadline for Conn {
    fn set_deadline(&mut self, at: Instant) -> io::Result<()> {
        self.deadline = Some(at);
        Ok(())
    }
}

impl Read for Conn {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let len = buf.len().min(u32::MAX as usize);
        let h = self.raw();
        self.complete(|ov| unsafe { ReadFile(h, Some(&mut buf[..len]), None, Some(ov)) })
    }
}

impl Write for Conn {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let len = buf.len().min(u32::MAX as usize);
        let h = self.raw();
        let n = self.complete(|ov| unsafe { WriteFile(h, Some(&buf[..len]), None, Some(ov)) })?;
        if n == 0 && len > 0 {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        Ok(n)
    }

    /// Waits until the client has read everything and closed its end, so
    /// disconnecting does not discard an unread reply. Bounded by the deadline.
    fn flush(&mut self) -> io::Result<()> {
        let mut scratch = [0u8; 512];
        while self.read(&mut scratch)? > 0 {}
        Ok(())
    }
}

impl Drop for Conn {
    fn drop(&mut self) {
        let _ = unsafe { DisconnectNamedPipe(self.raw()) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// A client that connects and never sends a byte is cut off at the deadline.
    #[test]
    fn reads_end_at_the_deadline() {
        use std::os::windows::fs::OpenOptionsExt;

        let name = format!(r"\\.\pipe\khandaq-deadline-test-{}", std::process::id());
        let h = unsafe {
            CreateNamedPipeW(
                &HSTRING::from(&name),
                FILE_FLAGS_AND_ATTRIBUTES(PIPE_ACCESS_DUPLEX.0) | FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                1,
                4096,
                4096,
                0,
                None,
            )
        };
        assert!(!h.is_invalid());
        let mut conn = Conn::new(unsafe { OwnedHandle::from_raw_handle(h.0) }).unwrap();
        let _client = std::fs::OpenOptions::new().access_mode(0x0010_0083).open(&name).unwrap();

        conn.set_deadline(Instant::now() + Duration::from_millis(200)).unwrap();
        let started = Instant::now();
        let err = conn.read(&mut [0u8; 16]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(5), "took {:?}", started.elapsed());
        assert_eq!(conn.read(&mut [0u8; 16]).unwrap_err().kind(), io::ErrorKind::TimedOut, "stays expired");
    }

    /// A reply is delivered and flush returns once the client hangs up.
    #[test]
    fn replies_reach_the_client() {
        use std::io::{BufRead, BufReader};
        use std::os::windows::fs::OpenOptionsExt;

        let name = format!(r"\\.\pipe\khandaq-reply-test-{}", std::process::id());
        let h = unsafe {
            CreateNamedPipeW(
                &HSTRING::from(&name),
                FILE_FLAGS_AND_ATTRIBUTES(PIPE_ACCESS_DUPLEX.0) | FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                1,
                4096,
                4096,
                0,
                None,
            )
        };
        assert!(!h.is_invalid());
        let mut conn = Conn::new(unsafe { OwnedHandle::from_raw_handle(h.0) }).unwrap();
        let client = std::fs::OpenOptions::new().access_mode(0x0010_0083).open(&name).unwrap();
        let reader = std::thread::spawn(move || {
            let mut line = String::new();
            BufReader::new(client).read_line(&mut line).unwrap();
            line
        });
        conn.set_deadline(Instant::now() + Duration::from_secs(5)).unwrap();
        conn.write_all(b"{\"ok\":true}\n").unwrap();
        conn.flush().unwrap();
        assert_eq!(reader.join().unwrap(), "{\"ok\":true}\n");
    }

    /// The caller is read from its own token (impersonation), at
    /// identification level as real clients connect, through the real SDDL
    /// with its mandatory label.
    #[test]
    fn peer_comes_from_the_client_token() {
        use std::os::windows::fs::OpenOptionsExt;

        let mut psd = PSECURITY_DESCRIPTOR::default();
        unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(PIPE_SDDL, SDDL_REVISION_1, &mut psd, None) }.unwrap();
        let sd = SecurityDescriptor(psd);
        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0.0,
            bInheritHandle: false.into(),
        };
        let name = format!(r"\\.\pipe\khandaq-peer-test-{}", std::process::id());
        let h = unsafe {
            CreateNamedPipeW(
                &HSTRING::from(&name),
                FILE_FLAGS_AND_ATTRIBUTES(PIPE_ACCESS_DUPLEX.0) | FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                4096,
                4096,
                0,
                Some(&sa),
            )
        };
        assert!(!h.is_invalid());
        let conn = Conn::new(unsafe { OwnedHandle::from_raw_handle(h.0) }).unwrap();
        // Exactly how real clients connect (agent_link::connect).
        let _client = std::fs::OpenOptions::new()
            .access_mode(0x0010_0083)
            .security_qos_flags(khandaq_core::agent_link::CLIENT_SECURITY_QOS)
            .open(&name)
            .unwrap();
        let peer = crate::acl::peer_of_pipe(conn.raw());
        assert!(peer.same_account, "{peer:?}");
        assert!(peer.account.is_some() && peer.id.as_deref().is_some_and(|i| i.starts_with("S-1-")), "{peer:?}");
        // Still the service's own identity afterwards.
        let after = crate::acl::peer_of_pipe(conn.raw());
        assert_eq!(after, peer);
    }

    /// QA on the installed Wave 1 build: through the real accept path Windows
    /// will not name the client until its request has been read.
    #[test]
    fn the_client_is_named_once_its_request_has_been_read() {
        use std::io::{BufRead, BufReader};
        use std::os::windows::fs::OpenOptionsExt;

        let name = format!(r"\\.\pipe\khandaq-peer-accept-test-{}", std::process::id());
        let h = unsafe {
            CreateNamedPipeW(
                &HSTRING::from(&name),
                FILE_FLAGS_AND_ATTRIBUTES(PIPE_ACCESS_DUPLEX.0) | FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                4096,
                4096,
                0,
                None,
            )
        };
        assert!(!h.is_invalid());
        let mut conn = Conn::new(unsafe { OwnedHandle::from_raw_handle(h.0) }).unwrap();
        let mut ov = conn.overlapped();
        let _ = unsafe { ConnectNamedPipe(conn.raw(), Some(&mut ov)) };
        let client_name = name.clone();
        let client = std::thread::spawn(move || {
            let mut f = std::fs::OpenOptions::new()
                .access_mode(0x0010_0083)
                .security_qos_flags(khandaq_core::agent_link::CLIENT_SECURITY_QOS)
                .open(&client_name)
                .unwrap();
            f.write_all(b"status\n").unwrap();
            f
        });
        let mut n = 0;
        unsafe { GetOverlappedResult(conn.raw(), &ov, &mut n, true) }.unwrap();
        conn.set_deadline(Instant::now() + std::time::Duration::from_secs(10)).unwrap();
        let mut reader = BufReader::new(conn);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let _client = client.join().unwrap();
        assert_eq!(line, "status\n");
        let peer = crate::acl::peer_of_pipe(reader.get_ref().raw());
        assert!(peer.same_account && peer.account.is_some(), "{peer:?}");
    }
}
