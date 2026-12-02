//! Talks to a running `khandaq-agent` over its local API v2
//! (`khandaq_core::ipc`): one JSON request line out, one JSON response line back,
//! over `\\.\pipe\khandaq` on Windows or `/run/khandaq/khandaq.sock` on Linux
//! (`KHANDAQ_SOCKET` overrides). The server is verified first
//! (`khandaq_core::agent_link`); an impostor's reply is never read.

use std::io::{self, BufRead, BufReader, Write};

use khandaq_core::agent_link::{self, Trust};
use khandaq_core::ipc::{PROTOCOL_VERSION, Request, Response};
use serde::de::DeserializeOwned;

/// Sends `req` and returns its `data`, or the agent's error message.
pub fn call<T: DeserializeOwned>(req: &Request) -> Result<T, String> {
    let line = serde_json::to_string(req).map_err(|e| e.to_string())?;
    let reply = request(&line).map_err(|e| {
        if agent_link::is_unverified(&e) { e.to_string() } else { format!("cannot reach the agent on {}: {e}", endpoint()) }
    })?;
    let value: serde_json::Value = serde_json::from_str(&reply).map_err(|e| format!("bad reply from the agent: {e}"))?;
    if value.get("protocol").is_none() {
        return Err(format!("the agent is too old for this command (needs protocol {PROTOCOL_VERSION}); update khandaq-agent"));
    }
    let response: Response<T> = serde_json::from_value(value).map_err(|e| format!("bad reply from the agent: {e}"))?;
    match (response.ok, response.data) {
        (true, Some(data)) => Ok(data),
        _ => Err(response.error.unwrap_or_else(|| "the agent returned an error".into())),
    }
}

pub fn endpoint() -> String {
    agent_link::endpoint()
}

fn request(req: &str) -> io::Result<String> {
    let endpoint = endpoint();
    let stream = agent_link::connect(&endpoint, Trust::for_endpoint(&endpoint))?;
    // Planning can take a while (e.g. listing available updates).
    #[cfg(unix)]
    stream.set_read_timeout(Some(std::time::Duration::from_secs(300)))?;
    let mut reader = BufReader::new(stream);
    reader.get_mut().write_all(format!("{req}\n").as_bytes())?;
    let mut reply = String::new();
    reader.read_line(&mut reply)?;
    if reply.is_empty() {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the agent closed the connection without replying"));
    }
    Ok(reply)
}
