//! Client side of the agent's local API v2 (`khandaq_core::ipc`): one JSON
//! request line, one JSON response line, over `\\.\pipe\khandaq` on Windows
//! or `/run/khandaq/khandaq.sock` on Linux (`KHANDAQ_SOCKET` overrides).
//! Agents older than v2 answer JSON requests with an error and no `protocol`;
//! the tray then falls back to their bare `status` / `scan-now` lines.
//!
//! Every connection first checks that the server is the agent service
//! (`khandaq_core::agent_link`); otherwise the call fails with an error for
//! which [`is_unverified`] is true, and nothing the server sent is used.

use std::io::{self, BufRead, BufReader, Write};

use khandaq_core::Report;
use khandaq_core::agent_link::{self, Trust};
use khandaq_core::ipc::{Request, Response, StatusData};
use serde::Deserialize;

pub use khandaq_core::agent_link::is_unverified;

#[derive(Debug, Deserialize)]
pub struct Status {
    pub ok: bool,
    #[serde(default)]
    pub scanning: bool,
    #[serde(default)]
    pub report: Option<Report>,
    #[serde(default)]
    pub error: Option<String>,
    /// Problems since the last scan, including live monitor events.
    #[serde(default)]
    pub events: Vec<khandaq_core::Finding>,
}

/// The last report and the `report_rev` naming it: later polls ask
/// `status_if_changed` and the agent leaves an unchanged report (a few
/// hundred KB) out of the answer.
static HELD: std::sync::Mutex<Option<(String, Report)>> = std::sync::Mutex::new(None);

pub fn status() -> io::Result<Status> {
    status_with(&call)
}

fn status_with(call: &dyn Fn(&Request) -> io::Result<String>) -> io::Result<Status> {
    let held = HELD.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let mut reply = match &held {
        Some((rev, _)) => call(&Request::StatusIfChanged { report_rev: rev.clone() })?,
        None => call(&Request::Status)?,
    };
    if is_pre_v2(&reply) {
        return legacy_status();
    }
    let mut response: Response<StatusData> = serde_json::from_str(&reply)?;
    if held.is_some() && !response.ok {
        // An agent that does not know `status_if_changed`.
        reply = call(&Request::Status)?;
        response = serde_json::from_str(&reply)?;
    }
    match (response.ok, response.data) {
        (true, Some(mut data)) => {
            if data.report_unchanged {
                data.report = held.map(|(_, report)| report);
            }
            remember(data.report_rev.as_deref(), data.report.as_ref());
            Ok(Status { ok: true, scanning: data.scanning, report: data.report, error: None, events: data.new_problems })
        }
        (_, _) => Err(io::Error::other(response.error.unwrap_or_else(|| "agent returned an error".into()))),
    }
}

fn remember(rev: Option<&str>, report: Option<&Report>) {
    *HELD.lock().unwrap_or_else(|e| e.into_inner()) = rev.zip(report).map(|(rev, report)| (rev.to_string(), report.clone()));
}

pub fn scan_now() -> io::Result<()> {
    let mut reply: serde_json::Value = serde_json::from_str(&call(&Request::ScanNow { only: None })?)?;
    if reply.get("protocol").is_none() && reply["ok"] == false {
        reply = serde_json::from_str(&request("scan-now")?)?;
    } else {
        reply = reply["data"].take();
    }
    if reply["queued"] == true { Ok(()) } else { Err(io::Error::other("agent did not queue the scan")) }
}

/// Tells the agent this session is running a full-screen app or game.
#[cfg(windows)]
pub fn report_fullscreen() -> io::Result<()> {
    call(&Request::ReportFullscreen).map(|_| ())
}

/// Tells the agent this session's tray runs, and whether alerts are muted.
#[cfg(windows)]
pub fn tray_alive(muted: bool) -> io::Result<()> {
    call(&Request::TrayAlive { muted }).map(|_| ())
}

fn call(req: &Request) -> io::Result<String> {
    request(&serde_json::to_string(req)?)
}

/// A v1 agent rejects JSON requests with `{"ok":false,"error":...}` and no `protocol`.
fn is_pre_v2(reply: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(reply).is_ok_and(|v| v.get("protocol").is_none() && v["ok"] == false)
}

fn legacy_status() -> io::Result<Status> {
    let status: Status = serde_json::from_str(&request("status")?)?;
    if !status.ok {
        return Err(io::Error::other(status.error.unwrap_or_else(|| "agent returned an error".into())));
    }
    Ok(status)
}

fn request(req: &str) -> io::Result<String> {
    let endpoint = agent_link::endpoint();
    let stream = agent_link::connect(&endpoint, Trust::for_endpoint(&endpoint))?;
    #[cfg(unix)]
    stream.set_read_timeout(Some(std::time::Duration::from_secs(30)))?;
    let mut reader = BufReader::new(stream);
    reader.get_mut().write_all(format!("{req}\n").as_bytes())?;
    let mut reply = String::new();
    reader.read_line(&mut reply)?;
    if reply.is_empty() {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "agent closed the connection without replying"));
    }
    Ok(reply)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Session 3B: once the tray holds a named report it asks
    /// `status_if_changed` and keeps its report when the agent leaves it
    /// out; an agent that does not know the request is asked `status`.
    #[test]
    fn status_keeps_the_report_the_agent_leaves_out() {
        let report = serde_json::json!({"started_at": "2026-11-12T00:00:00Z", "duration_ms": 1, "elevated": true,
            "platform": serde_json::to_value(khandaq_core::PlatformInfo::detect()).unwrap(), "runs": [],
            "score": serde_json::to_value(khandaq_core::score::compute([].iter())).unwrap()});
        let full = serde_json::json!({"ok": true, "protocol": 2, "data": {"agent_version": "1", "scanning": false, "report": report, "report_rev": "4.2026-11-12.0"}}).to_string();
        let unchanged = r#"{"ok":true,"protocol":2,"data":{"agent_version":"1","scanning":true,"report":null,"report_rev":"4.2026-11-12.0","report_unchanged":true}}"#;
        let asked = std::sync::Mutex::new(Vec::new());
        let agent = |req: &Request| {
            asked.lock().unwrap().push(serde_json::to_string(req).unwrap());
            Ok(if matches!(req, Request::StatusIfChanged { .. }) { unchanged.to_string() } else { full.clone() })
        };
        remember(None, None);
        assert!(status_with(&agent).unwrap().report.is_some());
        let again = status_with(&agent).unwrap();
        assert!(again.scanning, "the rest of the answer is used");
        assert_eq!(again.report.unwrap().duration_ms, 1, "the held report is kept");
        assert_eq!(asked.lock().unwrap()[1], r#"{"cmd":"status_if_changed","report_rev":"4.2026-11-12.0"}"#);

        let older = |req: &Request| {
            Ok(if matches!(req, Request::StatusIfChanged { .. }) {
                r#"{"ok":false,"protocol":2,"error":"invalid request"}"#.to_string()
            } else {
                full.clone()
            })
        };
        assert!(status_with(&older).unwrap().report.is_some());
        remember(None, None);
    }

    #[test]
    fn old_agents_are_detected_by_the_missing_protocol() {
        assert!(is_pre_v2(r#"{"ok":false,"error":"unknown request"}"#));
        assert!(!is_pre_v2(r#"{"ok":false,"protocol":2,"error":"x","data":null}"#));
        assert!(!is_pre_v2(r#"{"ok":true,"protocol":2,"data":{}}"#));
    }

    #[test]
    fn v2_status_request_line() {
        assert_eq!(serde_json::to_string(&Request::Status).unwrap(), r#"{"cmd":"status"}"#);
    }
}
