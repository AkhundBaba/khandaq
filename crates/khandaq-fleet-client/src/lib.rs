//! The agent's fleet reporter: enrolls this machine with a `khandaq-fleet`
//! server, uploads reports and polls for commands.
//!
//! Blocking by design (ureq + rustls); the agent calls it from its scheduler
//! thread:
//!
//! ```no_run
//! # use khandaq_fleet_client::*;
//! # fn demo(report: khandaq_core::Report, platform: khandaq_core::PlatformInfo) -> Result<(), FleetError> {
//! let mut fleet = FleetClient::new(FleetConfig::new("https://fleet.example:8443", "/var/lib/khandaq/fleet"))?;
//! fleet.ensure_enrolled(Some("kqe_…one-time token…"), "web02", &platform, "0.1.0")?;
//! // After every scan:
//! let upload = fleet.upload_for(report, vec![], vec![], vec![])?;
//! fleet.submit(upload)?;            // queues; sends when due or the verdict changed
//! // Every few minutes:
//! fleet.flush()?;                   // retries the queue with backoff
//! for cmd in fleet.poll_commands()? { /* run it, then */ fleet.ack(&cmd.id, true, None)?; }
//! # Ok(()) }
//! ```
//!
//! State lives in `state_dir`: `fleet-credentials.json` (machine id and API
//! key; owner-only permissions on Unix, the agent's protected data folder on
//! Windows) and `fleet-queue/` (pending uploads). Once credentials exist the
//! enrollment token is never sent again, so a leaked config file after
//! enrollment does not let anyone enroll more machines with it.

mod backoff;
mod queue;
mod tls;

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use khandaq_core::ipc::Acceptance;
use khandaq_core::{ActionOutcome, Finding, PlatformInfo, Report, Verdict};
use khandaq_fleet_proto::{
    CommandAck, CommandEnvelope, CommandsResponse, EnrollRequest, EnrollResponse, ErrorBody, FLEET_PROTOCOL_VERSION, PROTOCOL_HEADER,
    ReportUpload, UploadResponse, ai, limits, paths,
};
use khandaq_time::UtcTimestamp;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

pub use backoff::Backoff;
pub use queue::Queue;
pub use tls::{Trust, fingerprint, normalize_fingerprint};

const CREDENTIALS_FILE: &str = "fleet-credentials.json";
const QUEUE_DIR: &str = "fleet-queue";
const QUEUE_MAX: usize = 48;

#[derive(Debug, thiserror::Error)]
pub enum FleetError {
    #[error("fleet configuration: {0}")]
    Config(String),
    #[error("not enrolled with the fleet server")]
    NotEnrolled,
    /// The server rejected the token or key (revoked, expired, used up).
    #[error("the fleet server refused this machine's credentials: {0}")]
    Unauthorized(String),
    /// The server understood the request and refused it; retrying will not help.
    #[error("the fleet server rejected the request ({status}): {message}")]
    Rejected { status: u16, message: String },
    /// Network, timeout or 5xx: worth retrying later.
    #[error("could not reach the fleet server: {0}")]
    Transport(String),
    #[error("TLS: {0}")]
    Tls(String),
    #[error("local state: {0}")]
    Io(#[from] std::io::Error),
}

impl FleetError {
    pub fn is_transient(&self) -> bool {
        matches!(self, FleetError::Transport(_) | FleetError::Tls(_))
    }
}

#[derive(Debug, Clone)]
pub struct FleetConfig {
    /// `https://host[:port]`; plain HTTP is refused.
    pub server_url: String,
    pub trust: Trust,
    pub state_dir: PathBuf,
    /// Upload at least this often even when nothing changed. The server's
    /// enrollment answer overrides it.
    pub report_interval: Duration,
    pub timeout: Duration,
}

impl FleetConfig {
    pub fn new(server_url: impl Into<String>, state_dir: impl Into<PathBuf>) -> Self {
        Self {
            server_url: server_url.into(),
            trust: Trust::System,
            state_dir: state_dir.into(),
            report_interval: Duration::from_secs(15 * 60),
            timeout: Duration::from_secs(30),
        }
    }

    pub fn trust(mut self, trust: Trust) -> Self {
        self.trust = trust;
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Credentials {
    pub server_url: String,
    pub machine_id: String,
    pub api_key: String,
    #[serde(default)]
    pub report_interval_secs: Option<u64>,
}

/// What [`FleetClient::submit`] did with an upload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubmitOutcome {
    /// Sent now (together with anything older still queued).
    Sent,
    /// Queued; the server could not be reached and the queue will be retried.
    Queued,
    /// Not due yet and the verdict did not change; nothing stored.
    Skipped,
}

/// Whether an upload is due: always the first time, when the verdict changed,
/// or when `interval` passed since the last successful upload.
pub fn upload_due(last: Option<(Instant, Verdict)>, verdict: Verdict, interval: Duration, now: Instant) -> bool {
    match last {
        None => true,
        Some((at, v)) => v != verdict || now.saturating_duration_since(at) >= interval,
    }
}

pub struct FleetClient {
    config: FleetConfig,
    base: String,
    host: String,
    port: u16,
    agent: Option<ureq::Agent>,
    creds: Option<Credentials>,
    queue: Queue,
    backoff: Backoff,
    last_sent: Option<(Instant, Verdict)>,
    last_queued: Option<(Instant, Verdict)>,
    pending_commands: Vec<CommandEnvelope>,
}

impl FleetClient {
    pub fn new(config: FleetConfig) -> Result<Self, FleetError> {
        let (base, host, port) = parse_server_url(&config.server_url)?;
        fs::create_dir_all(&config.state_dir)?;
        let queue = Queue::open(config.state_dir.join(QUEUE_DIR), QUEUE_MAX)?;
        let creds = load_credentials(&config.state_dir)?.filter(|c| {
            let same = c.server_url == base;
            if !same {
                tracing::warn!(stored = %c.server_url, configured = %base, "fleet server changed; enrolling again");
            }
            same
        });
        Ok(Self {
            config,
            base,
            host,
            port,
            agent: None,
            creds,
            queue,
            backoff: Backoff::default(),
            last_sent: None,
            last_queued: None,
            pending_commands: Vec::new(),
        })
    }

    pub fn credentials(&self) -> Option<&Credentials> {
        self.creds.as_ref()
    }

    pub fn is_enrolled(&self) -> bool {
        self.creds.is_some()
    }

    pub fn queue_len(&self) -> usize {
        self.queue.len()
    }

    /// The interval the server asked for, or the configured one.
    pub fn report_interval(&self) -> Duration {
        self.creds.as_ref().and_then(|c| c.report_interval_secs).map(Duration::from_secs).unwrap_or(self.config.report_interval)
    }

    /// Enrolls unless credentials already exist. `token` may be `None` once enrolled.
    pub fn ensure_enrolled(
        &mut self,
        token: Option<&str>,
        hostname: &str,
        platform: &PlatformInfo,
        agent_version: &str,
    ) -> Result<&Credentials, FleetError> {
        if self.creds.is_none() {
            let token = token.filter(|t| !t.trim().is_empty()).ok_or(FleetError::NotEnrolled)?;
            self.enroll(token, hostname, platform, agent_version)?;
        }
        self.creds.as_ref().ok_or(FleetError::NotEnrolled)
    }

    /// Exchanges an enrollment token for this machine's key and stores it.
    pub fn enroll(
        &mut self,
        token: &str,
        hostname: &str,
        platform: &PlatformInfo,
        agent_version: &str,
    ) -> Result<&Credentials, FleetError> {
        let req = EnrollRequest {
            token: token.trim().to_owned(),
            hostname: hostname.to_owned(),
            platform: platform.clone(),
            agent_version: agent_version.to_owned(),
        };
        let resp: EnrollResponse = self.call("POST", paths::ENROLL, None, Some(&req))?.ok_or_else(empty_answer)?;
        let creds = Credentials {
            server_url: self.base.clone(),
            machine_id: resp.machine_id,
            api_key: resp.api_key,
            report_interval_secs: Some(resp.report_interval_secs).filter(|s| *s > 0),
        };
        save_credentials(&self.config.state_dir, &creds)?;
        tracing::info!(machine_id = %creds.machine_id, "enrolled with fleet server");
        self.creds = Some(creds);
        Ok(self.creds.as_ref().expect("just set"))
    }

    /// Forgets the stored key (e.g. after the server revoked it).
    pub fn forget_credentials(&mut self) -> Result<(), FleetError> {
        self.creds = None;
        match fs::remove_file(self.config.state_dir.join(CREDENTIALS_FILE)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }

    /// Wraps a report into an upload for this machine, trimming the extras to the protocol limits.
    /// AI findings leave as a name-only inventory: their evidence and user names stay here.
    pub fn upload_for(
        &self,
        mut report: Report,
        acceptances: Vec<Acceptance>,
        mut recent_events: Vec<Finding>,
        mut audit: Vec<ActionOutcome>,
    ) -> Result<ReportUpload, FleetError> {
        let creds = self.creds.as_ref().ok_or(FleetError::NotEnrolled)?;
        recent_events.truncate(limits::MAX_EVENTS);
        audit.truncate(limits::MAX_AUDIT);
        let ai_inventory = ai::inventory(&report);
        // TODO(before wiring into the agent): behaviour detections from the AI agent rules
        // (`av.behaviour` in recent_events) carry redacted command lines and are not scrubbed
        // here yet. `wiring_needs_a_privacy_registry_entry` keeps that from shipping unseen.
        report.runs.iter_mut().flat_map(|r| r.findings.iter_mut()).chain(recent_events.iter_mut()).for_each(ai::scrub);
        Ok(ReportUpload {
            machine_id: creds.machine_id.clone(),
            hostname: host_name(),
            platform: report.platform.clone(),
            agent_version: env!("CARGO_PKG_VERSION").to_owned(),
            report,
            acceptances,
            recent_events,
            audit,
            ai_inventory,
            queued_at: UtcTimestamp::now(),
        })
    }

    /// Queues the upload when it is due (first one, verdict changed, or the
    /// interval passed) and tries to send the queue.
    pub fn submit(&mut self, upload: ReportUpload) -> Result<SubmitOutcome, FleetError> {
        let verdict = upload.report.score.verdict;
        let now = Instant::now();
        if !upload_due(self.last_queued, verdict, self.report_interval(), now) {
            return Ok(SubmitOutcome::Skipped);
        }
        self.queue.push(&upload)?;
        self.last_queued = Some((now, verdict));
        // While backing off, only a verdict change is worth an early retry.
        let verdict_changed = self.last_sent.is_some_and(|(_, v)| v != verdict);
        if !self.backoff.ready(now) && !verdict_changed {
            return Ok(SubmitOutcome::Queued);
        }
        match self.flush_now() {
            Ok(0) => Ok(SubmitOutcome::Queued),
            Ok(_) => Ok(SubmitOutcome::Sent),
            Err(e) if e.is_transient() => {
                tracing::warn!(error = %e, queued = self.queue.len(), "fleet upload failed; will retry");
                Ok(SubmitOutcome::Queued)
            }
            Err(e) => Err(e),
        }
    }

    /// Sends queued uploads, oldest first, unless the backoff says to wait.
    /// Returns how many were sent.
    pub fn flush(&mut self) -> Result<usize, FleetError> {
        if !self.backoff.ready(Instant::now()) || self.queue.is_empty() {
            return Ok(0);
        }
        self.flush_now()
    }

    fn flush_now(&mut self) -> Result<usize, FleetError> {
        let mut sent = 0;
        for path in self.queue.pending()? {
            let upload = match Queue::load(&path) {
                Ok(u) => u,
                Err(e) => {
                    tracing::warn!(file = %path.display(), error = %e, "dropping unreadable queued upload");
                    Queue::remove(&path)?;
                    continue;
                }
            };
            match self.send_upload(&upload) {
                Ok(resp) => {
                    Queue::remove(&path)?;
                    self.backoff.record_success();
                    self.last_sent = Some((Instant::now(), upload.report.score.verdict));
                    self.pending_commands.extend(resp.commands);
                    sent += 1;
                }
                Err(e) if e.is_transient() => {
                    let wait = self.backoff.record_failure(Instant::now());
                    tracing::debug!(error = %e, ?wait, "fleet upload deferred");
                    return Err(e);
                }
                Err(FleetError::Rejected { status, message }) => {
                    // The server will never take this one; keep the queue moving.
                    tracing::warn!(status, %message, "fleet server rejected an upload; dropping it");
                    Queue::remove(&path)?;
                }
                Err(e) => return Err(e),
            }
        }
        Ok(sent)
    }

    fn send_upload(&mut self, upload: &ReportUpload) -> Result<UploadResponse, FleetError> {
        let key = self.creds.as_ref().ok_or(FleetError::NotEnrolled)?.api_key.clone();
        self.call("POST", paths::REPORT, Some(&key), Some(upload))?.ok_or_else(empty_answer)
    }

    /// Commands waiting on the server, plus any that arrived with an upload.
    pub fn poll_commands(&mut self) -> Result<Vec<CommandEnvelope>, FleetError> {
        let key = self.creds.as_ref().ok_or(FleetError::NotEnrolled)?.api_key.clone();
        let mut cmds = std::mem::take(&mut self.pending_commands);
        let resp: CommandsResponse = self.call::<(), _>("GET", paths::COMMANDS, Some(&key), None)?.ok_or_else(empty_answer)?;
        for c in resp.commands {
            if !cmds.iter().any(|have| have.id == c.id) {
                cmds.push(c);
            }
        }
        Ok(cmds)
    }

    pub fn ack(&mut self, command_id: &str, ok: bool, detail: Option<String>) -> Result<(), FleetError> {
        let key = self.creds.as_ref().ok_or(FleetError::NotEnrolled)?.api_key.clone();
        if !command_id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return Err(FleetError::Config("bad command id".into()));
        }
        self.call::<_, serde_json::Value>("POST", &paths::command_ack(command_id), Some(&key), Some(&CommandAck { ok, detail }))?;
        Ok(())
    }

    fn agent(&mut self) -> Result<ureq::Agent, FleetError> {
        if self.agent.is_none() {
            self.agent = Some(tls::agent(&self.config.trust, &self.host, self.port, self.config.timeout)?);
        }
        Ok(self.agent.clone().expect("just set"))
    }

    /// One JSON request. `Ok(None)` for `204 No Content`.
    fn call<B: Serialize, T: DeserializeOwned>(
        &mut self,
        method: &str,
        path: &str,
        key: Option<&str>,
        body: Option<&B>,
    ) -> Result<Option<T>, FleetError> {
        let agent = self.agent()?;
        let url = format!("{}{path}", self.base);
        let version = FLEET_PROTOCOL_VERSION.to_string();
        let auth = key.map(|k| format!("Bearer {k}"));
        let result = match (method, body) {
            ("GET", _) => {
                let mut req = agent.get(&url).header(PROTOCOL_HEADER, &version);
                if let Some(a) = &auth {
                    req = req.header("authorization", a);
                }
                req.call()
            }
            (_, body) => {
                let mut req = agent.post(&url).header(PROTOCOL_HEADER, &version);
                if let Some(a) = &auth {
                    req = req.header("authorization", a);
                }
                match body {
                    Some(b) => req.send_json(b),
                    None => req.send_empty(),
                }
            }
        };
        let mut resp = match result {
            Ok(r) => r,
            Err(e) => {
                // A TLS failure may mean the pinned certificate was replaced; rebuild next time.
                self.agent = None;
                return Err(FleetError::Transport(e.to_string()));
            }
        };
        let status = resp.status().as_u16();
        if status == 204 {
            return Ok(None);
        }
        if (200..300).contains(&status) {
            return resp
                .body_mut()
                .with_config()
                .limit(16 * 1024 * 1024)
                .read_json::<T>()
                .map(Some)
                .map_err(|e| FleetError::Transport(format!("bad answer: {e}")));
        }
        let message = resp
            .body_mut()
            .with_config()
            .limit(64 * 1024)
            .read_json::<ErrorBody>()
            .map(|b| b.error)
            .unwrap_or_else(|_| format!("HTTP {status}"));
        Err(match status {
            401 | 403 => FleetError::Unauthorized(message),
            408 | 429 | 500..=599 => FleetError::Transport(format!("HTTP {status}: {message}")),
            _ => FleetError::Rejected { status, message },
        })
    }
}

fn empty_answer() -> FleetError {
    FleetError::Transport("empty answer from the fleet server".into())
}

/// Splits `https://host[:port][/]` into the base URL (no trailing slash), host and port.
fn parse_server_url(url: &str) -> Result<(String, String, u16), FleetError> {
    let rest = url.trim().strip_prefix("https://").ok_or_else(|| FleetError::Config("server URL must start with https://".into()))?;
    let authority = rest.trim_end_matches('/');
    if authority.is_empty() || authority.contains(['/', '?', '#', '@', ' ']) {
        return Err(FleetError::Config("server URL must be https://host[:port] with no path".into()));
    }
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (h, after) = v6.split_once(']').ok_or_else(|| FleetError::Config("bad IPv6 server address".into()))?;
        (h.to_owned(), after.strip_prefix(':'))
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h.to_owned(), Some(p)),
            None => (authority.to_owned(), None),
        }
    };
    let port = match port {
        Some(p) => p.parse::<u16>().map_err(|_| FleetError::Config("bad port in server URL".into()))?,
        None => 443,
    };
    Ok((format!("https://{authority}"), host, port))
}

fn load_credentials(dir: &Path) -> Result<Option<Credentials>, FleetError> {
    match fs::read(dir.join(CREDENTIALS_FILE)) {
        Ok(bytes) => {
            serde_json::from_slice(&bytes).map(Some).map_err(|e| FleetError::Config(format!("{CREDENTIALS_FILE} is corrupt: {e}")))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn save_credentials(dir: &Path, creds: &Credentials) -> Result<(), FleetError> {
    let path = dir.join(CREDENTIALS_FILE);
    let tmp = dir.join(format!("{CREDENTIALS_FILE}.tmp"));
    let json = serde_json::to_vec_pretty(creds).map_err(std::io::Error::other)?;
    write_private(&tmp, &json)?;
    fs::rename(&tmp, &path)?;
    Ok(())
}

#[cfg(unix)]
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(path)?;
    f.write_all(bytes)
}

#[cfg(not(unix))]
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    // The agent's state folder is already restricted to SYSTEM and Administrators.
    fs::write(path, bytes)
}

/// This machine's host name.
pub fn host_name() -> String {
    #[cfg(windows)]
    let name = std::env::var("COMPUTERNAME").ok();
    #[cfg(not(windows))]
    let name = fs::read_to_string("/proc/sys/kernel/hostname").ok().map(|s| s.trim().to_owned());
    name.filter(|n| khandaq_fleet_proto::valid_hostname(n)).unwrap_or_else(|| "unknown-host".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_url_parsing() {
        assert_eq!(parse_server_url("https://fleet.example").unwrap(), ("https://fleet.example".into(), "fleet.example".into(), 443));
        assert_eq!(parse_server_url("https://127.0.0.1:8443/").unwrap(), ("https://127.0.0.1:8443".into(), "127.0.0.1".into(), 8443));
        assert_eq!(parse_server_url("https://[::1]:9000").unwrap().1, "::1");
        assert!(parse_server_url("http://fleet.example").is_err());
        assert!(parse_server_url("https://fleet.example/api").is_err());
        assert!(parse_server_url("https://user@fleet.example").is_err());
    }

    #[test]
    fn upload_due_on_change_or_interval() {
        let now = Instant::now();
        let hour = Duration::from_secs(3600);
        assert!(upload_due(None, Verdict::Safe, hour, now));
        assert!(!upload_due(Some((now, Verdict::Safe)), Verdict::Safe, hour, now + Duration::from_secs(60)));
        assert!(upload_due(Some((now, Verdict::Safe)), Verdict::Critical, hour, now + Duration::from_secs(60)));
        assert!(upload_due(Some((now, Verdict::Safe)), Verdict::Safe, hour, now + hour));
    }

    #[test]
    fn credentials_round_trip_and_server_change() {
        let dir = tempfile::tempdir().unwrap();
        let creds = Credentials {
            server_url: "https://a.example".into(),
            machine_id: "m_1".into(),
            api_key: "k".into(),
            report_interval_secs: Some(600),
        };
        save_credentials(dir.path(), &creds).unwrap();
        assert_eq!(load_credentials(dir.path()).unwrap(), Some(creds));

        let same = FleetClient::new(FleetConfig::new("https://a.example/", dir.path())).unwrap();
        assert!(same.is_enrolled());
        assert_eq!(same.report_interval(), Duration::from_secs(600));
        let other = FleetClient::new(FleetConfig::new("https://b.example", dir.path())).unwrap();
        assert!(!other.is_enrolled());
    }

    #[test]
    fn uploads_carry_an_ai_inventory_without_paths_or_users() {
        let dir = tempfile::tempdir().unwrap();
        let creds = Credentials {
            server_url: "https://a.example".into(),
            machine_id: "m_1".into(),
            api_key: "k".into(),
            report_interval_secs: None,
        };
        save_credentials(dir.path(), &creds).unwrap();
        let client = FleetClient::new(FleetConfig::new("https://a.example", dir.path())).unwrap();
        let mut report: Report = serde_json::from_str(include_str!("../../khandaq-fleet/tests/fixtures/scan-windows.json")).unwrap();
        let tools = Finding::new(
            "sw.ai.tools",
            khandaq_core::Domain::Software,
            khandaq_core::Severity::Info,
            khandaq_core::Status::Pass,
            "carol: 1",
        )
        .key("sum.sw.ai.tools.user", &[("user", "carol"), ("n", "1")])
        .evidence("codex", r"Codex 0.60.1 (C:\Users\carol\.codex)");
        let event =
            Finding::new("sw.ai.changes", khandaq_core::Domain::Software, khandaq_core::Severity::Medium, khandaq_core::Status::Warn, "x")
                .key("sum.sw.ai.changes.mcp", &[("tool", "Codex"), ("user", "carol"), ("server", "s")])
                .evidence("file", "/home/carol/.codex/config.toml");
        report.runs[0].findings.push(tools);
        let up = client.upload_for(report, vec![], vec![event], vec![]).unwrap();
        assert_eq!(up.ai_inventory.items[0].name, "codex");
        assert_eq!(up.ai_inventory.items[0].detail, "Codex 0.60.1");
        let wire = serde_json::to_string(&up).unwrap();
        assert!(!wire.contains("carol"), "a user name left the machine");
        assert!(!wire.contains(".codex"), "a path left the machine");
    }

    #[test]
    fn queue_keeps_order_and_caps() {
        let dir = tempfile::tempdir().unwrap();
        let q = Queue::open(dir.path(), 3).unwrap();
        let report: Report = serde_json::from_str(include_str!("../../khandaq-fleet/tests/fixtures/scan-windows.json")).unwrap();
        for i in 0..5 {
            let mut u = ReportUpload {
                machine_id: format!("m_{i}"),
                hostname: "h".into(),
                platform: report.platform.clone(),
                agent_version: "0.1.0".into(),
                report: report.clone(),
                acceptances: vec![],
                recent_events: vec![],
                audit: vec![],
                ai_inventory: Default::default(),
                queued_at: UtcTimestamp::now(),
            };
            u.report.runs.truncate(1);
            q.push(&u).unwrap();
        }
        let ids: Vec<String> = q.pending().unwrap().iter().map(|p| Queue::load(p).unwrap().machine_id).collect();
        assert_eq!(ids, ["m_2", "m_3", "m_4"]);
    }

    /// The agent does not report to a fleet yet. Whoever wires this client into
    /// it must register the connection in the privacy registry first, and settle
    /// how AI behaviour detections are scrubbed (see `upload_for`).
    #[test]
    fn wiring_needs_a_privacy_registry_entry() {
        let crates = concat!(env!("CARGO_MANIFEST_DIR"), "/..");
        let registry = std::fs::read_to_string(format!("{crates}/khandaq-core/src/privacy/connections.rs")).unwrap();
        let registered = registry.contains("id: \"fleet\"");
        for dir in std::fs::read_dir(crates).unwrap().flatten() {
            let name = dir.file_name().to_string_lossy().into_owned();
            if ["khandaq-fleet", "khandaq-fleet-client"].contains(&name.as_str()) {
                continue;
            }
            let manifest = std::fs::read_to_string(dir.path().join("Cargo.toml")).unwrap_or_default();
            assert!(
                registered || !manifest.contains("khandaq-fleet-client"),
                "{name} uses the fleet client: register it in connections.rs first"
            );
        }
    }
}
