//! Wire format between an Al-Khandaq agent and the fleet server.
//!
//! All endpoints speak JSON over HTTPS. The agent first enrolls with a
//! one-time token an administrator created ([`EnrollRequest`] →
//! [`EnrollResponse`]); the answer carries a per-machine API key that the
//! agent stores and sends as `Authorization: Bearer <key>` on every later
//! call. Enrollment tokens are never accepted by the report endpoints, and
//! machine keys are never accepted by the admin UI.
//!
//! | Method | Path                          | Body              | Answer              |
//! |--------|-------------------------------|-------------------|---------------------|
//! | POST   | [`paths::ENROLL`]             | [`EnrollRequest`] | [`EnrollResponse`]  |
//! | POST   | [`paths::REPORT`]             | [`ReportUpload`]  | [`UploadResponse`]  |
//! | GET    | [`paths::COMMANDS`]           | –                 | [`CommandsResponse`]|
//! | POST   | `/api/v1/commands/{id}/ack`   | [`CommandAck`]    | `204 No Content`    |
//!
//! Errors are a non-2xx status with an [`ErrorBody`]. `401` means the key or
//! token is not (or no longer) valid; the agent must stop retrying with it.

pub mod ai;

use khandaq_core::ipc::Acceptance;
use khandaq_core::{ActionOutcome, Finding, PlatformInfo, Report};
use khandaq_time::UtcTimestamp;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Bumped on breaking changes to these types.
pub const FLEET_PROTOCOL_VERSION: u32 = 1;

/// Name of the header carrying [`FLEET_PROTOCOL_VERSION`] on every request.
pub const PROTOCOL_HEADER: &str = "x-khandaq-fleet-protocol";

pub mod paths {
    pub const ENROLL: &str = "/api/v1/enroll";
    pub const REPORT: &str = "/api/v1/report";
    pub const COMMANDS: &str = "/api/v1/commands";

    /// Path to acknowledge one command.
    pub fn command_ack(id: &str) -> String {
        format!("/api/v1/commands/{id}/ack")
    }
}

/// Limits both sides enforce. The server rejects uploads over them; the
/// client trims recent events and audit entries to fit before sending.
pub mod limits {
    /// Largest accepted request body, bytes.
    pub const MAX_UPLOAD_BYTES: usize = 8 * 1024 * 1024;
    pub const MAX_RUNS: usize = 2_000;
    pub const MAX_FINDINGS: usize = 50_000;
    pub const MAX_ACCEPTANCES: usize = 1_000;
    pub const MAX_EVENTS: usize = 200;
    pub const MAX_AUDIT: usize = 200;
    pub const MAX_HOSTNAME: usize = 253;
    pub const MAX_AGENT_VERSION: usize = 64;
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EnrollRequest {
    /// The one-time (or N-use) enrollment token from the administrator.
    pub token: String,
    pub hostname: String,
    pub platform: PlatformInfo,
    pub agent_version: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EnrollResponse {
    /// Server-assigned machine id, stable for the life of the enrollment.
    pub machine_id: String,
    /// Secret for this machine only. The server keeps just its SHA-256 hash,
    /// so it cannot be shown again; re-enroll to get a new one.
    pub api_key: String,
    /// How often the server would like a report when nothing changes.
    pub report_interval_secs: u64,
}

/// One report upload. Sent every few minutes and whenever the verdict changes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportUpload {
    /// Must match the machine the API key belongs to.
    pub machine_id: String,
    pub hostname: String,
    pub platform: PlatformInfo,
    pub agent_version: String,
    pub report: Report,
    /// Every acceptance (◆) currently on the agent. The server re-scores the
    /// report with them, so the fleet score matches the machine's own.
    #[serde(default)]
    pub acceptances: Vec<Acceptance>,
    /// Monitor events since the previous upload, newest first.
    #[serde(default)]
    pub recent_events: Vec<Finding>,
    /// Finished action runs, newest first; the server de-duplicates them.
    #[serde(default)]
    pub audit: Vec<ActionOutcome>,
    /// AI tools, MCP servers, extensions, exposed AI servers and risky AI
    /// settings: names, versions and counts only (see [`ai`]). Older agents
    /// send none.
    #[serde(default, skip_serializing_if = "ai::AiInventory::is_empty")]
    pub ai_inventory: ai::AiInventory,
    /// When the agent queued this upload (it may arrive later after an outage).
    pub queued_at: UtcTimestamp,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UploadResponse {
    /// Id of the stored report.
    pub report_id: i64,
    /// Commands waiting for this machine, so a separate poll is not needed
    /// right after an upload.
    #[serde(default)]
    pub commands: Vec<CommandEnvelope>,
}

/// Server-to-agent requests. Deliberately small: the agent decides whether
/// and how to act on each one, and changes to the machine still need a plan a
/// person approves locally.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Command {
    /// Run a full scan and upload the result.
    ScanNow,
    /// Build a read-only plan for an action and upload it (reserved; agents
    /// that do not support it acknowledge with `ok: false`).
    RequestPlan {
        action_id: String,
        #[serde(default)]
        args: BTreeMap<String, String>,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CommandEnvelope {
    pub id: String,
    pub issued_at: UtcTimestamp,
    /// Admin who queued it, for the agent's own log.
    pub issued_by: String,
    pub command: Command,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CommandsResponse {
    pub commands: Vec<CommandEnvelope>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CommandAck {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ErrorBody {
    pub error: String,
}

/// True for host names the server accepts: 1–253 characters of ASCII
/// letters, digits, `-`, `_` and `.`.
pub fn valid_hostname(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= limits::MAX_HOSTNAME
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// True for agent version strings the server accepts (printable ASCII, no spaces).
pub fn valid_agent_version(v: &str) -> bool {
    !v.is_empty() && v.len() <= limits::MAX_AGENT_VERSION && v.bytes().all(|b| b.is_ascii_graphic())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands_use_cmd_tag() {
        let c: Command = serde_json::from_str(r#"{"cmd":"scan_now"}"#).unwrap();
        assert_eq!(c, Command::ScanNow);
        let c: Command = serde_json::from_str(r#"{"cmd":"request_plan","action_id":"sw.package.upgrade"}"#).unwrap();
        assert!(matches!(c, Command::RequestPlan { ref action_id, .. } if action_id == "sw.package.upgrade"));
        assert_eq!(serde_json::to_string(&Command::ScanNow).unwrap(), r#"{"cmd":"scan_now"}"#);
    }

    #[test]
    fn hostname_validation() {
        assert!(valid_hostname("LAP-014"));
        assert!(valid_hostname("ubu-web02.corp.example"));
        assert!(!valid_hostname(""));
        assert!(!valid_hostname("bad host"));
        assert!(!valid_hostname("<script>"));
        assert!(!valid_hostname(&"a".repeat(254)));
    }

    #[test]
    fn agent_version_validation() {
        assert!(valid_agent_version("0.1.0"));
        assert!(!valid_agent_version("0.1 beta"));
        assert!(!valid_agent_version(""));
    }

    #[test]
    fn ack_path() {
        assert_eq!(paths::command_ack("c_1"), "/api/v1/commands/c_1/ack");
    }
}
