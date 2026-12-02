//! Client for the agent's local API (`khandaq_core::ipc`): one JSON request
//! line and one JSON response line per connection, over `\\.\pipe\khandaq` on
//! Windows or `/run/khandaq/khandaq.sock` on Linux. `KHANDAQ_SOCKET` overrides
//! the endpoint on both, which the tests use to point at a fake server.
//!
//! Every connection first checks that the server is the agent service
//! (`khandaq_core::agent_link`); anything else is [`ClientError::Unverified`]
//! and nothing it sent is shown.
//!
//! Deliberately independent of `khandaq-agent`: the app only shares the
//! protocol and connection code in `khandaq-core`.

use std::fmt;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use khandaq_core::agent_link::{self, Trust, UNVERIFIED};
use khandaq_core::ipc::{NEEDS_ADMIN, NEEDS_LICENCE, PROTOCOL_VERSION, Request, Response};
use serde_json::Value;

/// How long one call may take before the app treats the agent as unresponsive.
const CALL_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug)]
pub enum ClientError {
    /// Nothing is listening: the service is stopped or not installed.
    Offline(io::Error),
    /// Something answers on the endpoint, but it is not the agent service.
    Unverified(io::Error),
    /// Connected, but the reply was not a protocol line.
    Protocol(String),
    /// The agent answered `ok: false`.
    Agent(String),
    /// The agent speaks an older protocol than this app needs.
    OldAgent(u32),
    /// No reply within [`CALL_TIMEOUT`].
    Timeout,
}

impl ClientError {
    /// Stable code the UI maps to a translated sentence.
    pub fn code(&self) -> &'static str {
        match self {
            ClientError::Offline(_) => "offline",
            ClientError::Unverified(_) => "unverified",
            ClientError::Protocol(_) => "protocol",
            // The UI offers elevation for this one.
            ClientError::Agent(m) if m == NEEDS_ADMIN => "needs_admin",
            // An organisation feature without an organisation key; the UI
            // points at the licence settings. Fixes never get this answer.
            ClientError::Agent(m) if m == NEEDS_LICENCE => "needs_org_key",
            ClientError::Agent(_) => "agent",
            ClientError::OldAgent(_) => "old_agent",
            ClientError::Timeout => "timeout",
        }
    }
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClientError::Offline(e) => write!(f, "the agent is not running ({e})"),
            ClientError::Unverified(e) => write!(f, "{UNVERIFIED}: {e}"),
            ClientError::Protocol(m) => write!(f, "unexpected reply from the agent: {m}"),
            ClientError::Agent(m) => write!(f, "{m}"),
            ClientError::OldAgent(v) => {
                write!(f, "the agent speaks protocol {v}; this app needs {PROTOCOL_VERSION}")
            }
            ClientError::Timeout => write!(f, "the agent did not answer in time"),
        }
    }
}

impl std::error::Error for ClientError {}

#[derive(Debug, Clone)]
pub struct Client {
    endpoint: String,
    trust: Trust,
}

impl Default for Client {
    fn default() -> Self {
        Self::new(agent_link::endpoint())
    }
}

impl Client {
    /// Only the agent service is trusted on the default endpoint; on any
    /// other a server running as this user is accepted too.
    pub fn new(endpoint: impl Into<String>) -> Self {
        let endpoint = endpoint.into();
        Self { trust: Trust::for_endpoint(&endpoint), endpoint }
    }

    /// Like [`Client::new`], but with an explicit trust rule.
    #[cfg(test)]
    fn with_trust(endpoint: impl Into<String>, trust: Trust) -> Self {
        Self { endpoint: endpoint.into(), trust }
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// Sends one request and returns the response's `data` (`null` when absent).
    /// Runs on a helper thread so a stuck agent cannot hang the caller.
    pub fn call(&self, request: &Request) -> Result<Value, ClientError> {
        let line = serde_json::to_string(request).map_err(|e| ClientError::Protocol(e.to_string()))?;
        let (endpoint, trust) = (self.endpoint.clone(), self.trust);
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let _ = tx.send(connect(&endpoint, trust).and_then(|s| exchange(s, &line)));
        });
        rx.recv_timeout(CALL_TIMEOUT).unwrap_or(Err(ClientError::Timeout))
    }
}

/// Writes `line` plus a newline, reads one reply line and unwraps the [`Response`].
pub fn exchange<S: Read + Write>(stream: S, line: &str) -> Result<Value, ClientError> {
    let mut reader = BufReader::new(stream);
    let io = |e: io::Error| ClientError::Protocol(e.to_string());
    reader.get_mut().write_all(format!("{line}\n").as_bytes()).map_err(io)?;
    reader.get_mut().flush().map_err(io)?;
    let mut reply = String::new();
    reader.read_line(&mut reply).map_err(io)?;
    if reply.trim().is_empty() {
        return Err(ClientError::Protocol("the agent closed the connection without replying".into()));
    }
    parse_reply(&reply)
}

pub fn parse_reply(reply: &str) -> Result<Value, ClientError> {
    let response: Response<Value> = serde_json::from_str(reply.trim()).map_err(|e| ClientError::Protocol(e.to_string()))?;
    if response.protocol < PROTOCOL_VERSION {
        return Err(ClientError::OldAgent(response.protocol));
    }
    if !response.ok {
        return Err(ClientError::Agent(response.error.unwrap_or_else(|| "the agent refused the request".into())));
    }
    Ok(response.data.unwrap_or(Value::Null))
}

/// Connects and verifies the server; the stream is only returned for the agent.
fn connect(endpoint: &str, trust: Trust) -> Result<agent_link::Stream, ClientError> {
    match agent_link::connect(endpoint, trust) {
        Ok(stream) => {
            #[cfg(unix)]
            stream.set_read_timeout(Some(CALL_TIMEOUT)).map_err(ClientError::Offline)?;
            Ok(stream)
        }
        Err(e) if agent_link::is_unverified(&e) => Err(ClientError::Unverified(e)),
        Err(e) => Err(ClientError::Offline(e)),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A fake agent: answers each connection with `reply(request_line)`.
    #[cfg(windows)]
    pub(crate) fn fake_agent(name: &str, connections: usize, reply: fn(&str) -> String) -> thread::JoinHandle<Vec<String>> {
        use std::fs::File;
        use std::os::windows::io::FromRawHandle;
        use windows::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
        use windows::Win32::System::Pipes::{ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE, PIPE_WAIT};
        use windows::core::HSTRING;

        let name = HSTRING::from(name);
        let (ready_tx, ready_rx) = mpsc::channel();
        let handle = thread::spawn(move || {
            let mut seen = Vec::new();
            for _ in 0..connections {
                let pipe = unsafe {
                    CreateNamedPipeW(&name, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, None)
                };
                assert!(!pipe.is_invalid(), "CreateNamedPipeW failed");
                let _ = ready_tx.send(());
                // ERROR_PIPE_CONNECTED (client won the race) is fine too.
                let _ = unsafe { ConnectNamedPipe(pipe, None) };
                let file = unsafe { File::from_raw_handle(pipe.0) };
                let mut reader = BufReader::new(file);
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                reader.get_mut().write_all(format!("{}\n", reply(line.trim())).as_bytes()).unwrap();
                reader.get_mut().flush().unwrap();
                seen.push(line.trim().to_owned());
                // Dropping the File closes the handle; wait for the client to read first.
                let mut rest = String::new();
                let _ = reader.read_line(&mut rest);
            }
            seen
        });
        ready_rx.recv().unwrap();
        handle
    }

    #[cfg(unix)]
    pub(crate) fn fake_agent(name: &str, connections: usize, reply: fn(&str) -> String) -> thread::JoinHandle<Vec<String>> {
        let _ = std::fs::remove_file(name);
        let listener = std::os::unix::net::UnixListener::bind(name).unwrap();
        thread::spawn(move || {
            let mut seen = Vec::new();
            for stream in listener.incoming().take(connections) {
                let mut reader = BufReader::new(stream.unwrap());
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                reader.get_mut().write_all(format!("{}\n", reply(line.trim())).as_bytes()).unwrap();
                seen.push(line.trim().to_owned());
            }
            seen
        })
    }

    pub(crate) fn endpoint(tag: &str) -> String {
        let unique = format!("khandaq-app-test-{tag}-{}", std::process::id());
        if cfg!(windows) { format!(r"\\.\pipe\{unique}") } else { std::env::temp_dir().join(unique).to_string_lossy().into_owned() }
    }

    fn echo_cmd(line: &str) -> String {
        let v: Value = serde_json::from_str(line).unwrap();
        serde_json::to_string(&Response::ok(serde_json::json!({ "echo": v["cmd"] }))).unwrap()
    }

    #[test]
    fn sends_one_tagged_line_and_reads_data() {
        let name = endpoint("ok");
        let server = fake_agent(&name, 2, echo_cmd);
        let client = Client::new(&name);
        let data = client.call(&Request::Status).unwrap();
        assert_eq!(data["echo"], "status");
        let data = client.call(&Request::ApplyAction { plan_id: "p1".into(), approved_by: "Amr".into() }).unwrap();
        assert_eq!(data["echo"], "apply_action");
        let seen = server.join().unwrap();
        assert_eq!(seen[0], r#"{"cmd":"status"}"#);
        assert!(seen[1].contains(r#""plan_id":"p1""#) && seen[1].contains(r#""approved_by":"Amr""#));
    }

    #[test]
    fn agent_errors_and_old_protocols_are_reported() {
        let name = endpoint("err");
        let server = fake_agent(&name, 2, |line| {
            if line.contains(r#""cmd":"status""#) {
                r#"{"ok":true,"protocol":1,"data":{}}"#.into()
            } else {
                serde_json::to_string(&Response::<()>::err("plan expired")).unwrap()
            }
        });
        let client = Client::new(&name);
        assert!(matches!(client.call(&Request::Status), Err(ClientError::OldAgent(1))));
        match client.call(&Request::ActionStatus { run_id: "r".into() }) {
            Err(ClientError::Agent(m)) => assert_eq!(m, "plan expired"),
            other => panic!("unexpected {other:?}"),
        }
        server.join().unwrap();
    }

    /// A server that is not the agent service (here: this test process on
    /// an endpoint that only trusts the service) is refused before anything
    /// is sent, and its reply is never shown.
    #[test]
    fn an_unverified_server_is_refused() {
        let name = endpoint("squat");
        let _server = fake_agent(&name, 1, |_| r#"{"ok":true,"protocol":2,"data":{"verdict":"Safe"}}"#.into());
        let client = Client::with_trust(&name, Trust::Service);
        let err = client.call(&Request::Status).unwrap_err();
        if cfg!(unix) && khandaq_core::platform::is_elevated() {
            return; // root is the service on Linux
        }
        assert_eq!(err.code(), "unverified", "{err}");
        assert!(err.to_string().starts_with(UNVERIFIED));
        // Unblock the fake agent, which waits for one connection.
        let _ = Client::new(&name).call(&Request::Status);
    }

    #[test]
    fn missing_agent_is_offline() {
        let client = Client::new(endpoint("absent"));
        let err = client.call(&Request::Status).unwrap_err();
        assert_eq!(err.code(), "offline");
    }

    #[test]
    fn garbage_reply_is_a_protocol_error() {
        assert!(matches!(parse_reply("status ok"), Err(ClientError::Protocol(_))));
        assert!(matches!(parse_reply(r#"{"ok":true,"protocol":2,"data":null}"#), Ok(Value::Null)));
    }

    #[test]
    fn exchange_over_in_memory_stream() {
        struct Duplex {
            input: io::Cursor<Vec<u8>>,
            output: Vec<u8>,
        }
        impl Read for Duplex {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.input.read(buf)
            }
        }
        impl Write for Duplex {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.output.write(buf)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let reply = b"{\"ok\":true,\"protocol\":2,\"data\":{\"queued\":true}}\n".to_vec();
        let mut duplex = Duplex { input: io::Cursor::new(reply), output: Vec::new() };
        let data = exchange(&mut duplex, r#"{"cmd":"scan_now"}"#).unwrap();
        assert_eq!(data["queued"], true);
        assert_eq!(duplex.output, b"{\"cmd\":\"scan_now\"}\n");
    }
}
