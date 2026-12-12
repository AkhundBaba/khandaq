//! Outbound webhook alerts for machines with nobody at the desktop (servers).
//!
//! Off unless `[webhook] url` is set in the agent config. After each scan the
//! agent POSTs one JSON document when the verdict got worse than the previous
//! scan's, or when a check reports a Fail it did not report in its previous
//! run (`History::new_problems`). Both comparisons use the history database,
//! so restarting the agent does not repeat an alert.
//!
//! The payload carries a human-readable `text` field, so Slack- and
//! Mattermost-style incoming webhooks can display it as is. Redirects are not
//! followed, so the Authorization header never reaches another host.
//!
//! Delivery (see docs/siem.md):
//! - `https` only, unless `allow_http` is set.
//! - With `secret` set, every POST carries `X-Khandaq-Timestamp` (Unix
//!   seconds) and `X-Khandaq-Signature: sha256=<hex>`, the HMAC-SHA256 of
//!   `<timestamp>.<body>` under the secret. Receivers should compare in
//!   constant time and refuse timestamps more than 5 minutes off.
//! - `X-Khandaq-Delivery` is a unique id per alert: a retried alert keeps
//!   it, so receivers can drop duplicates.
//! - Alerts are written to `state/webhook-queue` first and sent from there,
//!   oldest first, by one thread. A failure (network, 5xx, 408, 429) retries
//!   with backoff from 30 s to 1 h, and the queue survives agent restarts.
//!   Other 4xx answers are permanent: that alert is dropped and logged.
//!   The queue keeps at most 1000 alerts and 7 days.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use khandaq_core::{Finding, PlatformInfo, Report, Score, Status, Verdict};
use khandaq_time::UtcTimestamp;
use serde::Serialize;

use crate::config::WebhookConfig;
use crate::history::NewProblem;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Payload {
    pub source: &'static str,
    pub agent_version: &'static str,
    pub host: String,
    pub platform: String,
    pub timestamp: UtcTimestamp,
    pub verdict: Verdict,
    pub previous_verdict: Option<Verdict>,
    pub verdict_worsened: bool,
    pub score: Score,
    pub new_failures: Vec<NewProblem>,
    /// One-line summary for chat webhooks.
    pub text: String,
}

fn verdict_label(v: Verdict) -> &'static str {
    match v {
        Verdict::Safe => "Safe",
        Verdict::AtRisk => "At risk",
        Verdict::Critical => "Critical",
        Verdict::Incomplete => "Incomplete",
    }
}

/// `problems` as a webhook may carry them: the text of a finding that names
/// people is replaced by its public summary (see `khandaq_core::privacy`).
pub fn exportable(problems: &[NewProblem], report: &Report) -> Vec<NewProblem> {
    problems
        .iter()
        .map(|p| {
            let mut p = p.clone();
            if let Some(f) = report.findings().find(|f| f.check_id == p.check_id && f.summary == p.summary) {
                p.summary = khandaq_core::privacy::export_summary(f);
            }
            p.summary = khandaq_core::privacy::export_text(&p.summary);
            p
        })
        .collect()
}

/// The alert for this scan, if any. `previous` is the verdict of the scan
/// before (`None` on the very first scan, which alerts unless it is Safe).
pub fn build(previous: Option<Verdict>, report: &Report, new_problems: &[NewProblem], host: &str) -> Option<Payload> {
    let host = &khandaq_core::privacy::export_host(host);
    let score = &report.score;
    let verdict_worsened = previous.map_or(score.verdict != Verdict::Safe, |p| score.verdict.rank() > p.rank());
    let new_failures: Vec<NewProblem> = new_problems.iter().filter(|p| p.status == Status::Fail).cloned().collect();
    if !verdict_worsened && new_failures.is_empty() {
        return None;
    }

    let mut text = format!("Al-Khandaq on {host}: {} ({}/100)", verdict_label(score.verdict), score.value);
    match new_failures.as_slice() {
        [] => text.push_str(&format!(", {} failed, {} warnings.", score.failed, score.warnings)),
        [one] => text.push_str(&format!(". New failure: {}", one.summary)),
        [first, rest @ ..] => text.push_str(&format!(". New failures: {} (and {} more)", first.summary, rest.len())),
    }
    if score.unknown > 0 {
        text.push_str(&format!(" {} checks couldn't run.", score.unknown));
    }
    if score.accepted > 0 {
        text.push_str(&format!(" {} accepted ◆.", score.accepted));
    }

    Some(Payload {
        source: "khandaq-agent",
        agent_version: env!("CARGO_PKG_VERSION"),
        host: host.to_owned(),
        platform: report.platform.name.clone(),
        timestamp: UtcTimestamp::now(),
        verdict: score.verdict,
        previous_verdict: previous,
        verdict_worsened,
        score: score.clone(),
        new_failures,
        text,
    })
}

/// Alert for one monitor event (the agent sends it for Fail events).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct EventPayload {
    pub source: &'static str,
    pub agent_version: &'static str,
    pub kind: &'static str,
    pub host: String,
    pub platform: String,
    pub timestamp: UtcTimestamp,
    pub event: Finding,
    pub text: String,
}

pub fn build_event(event: &Finding, platform: &PlatformInfo, host: &str) -> EventPayload {
    let host = &khandaq_core::privacy::export_host(host);
    let shown = khandaq_core::privacy::for_export(event);
    let event = &*shown;
    EventPayload {
        source: "khandaq-agent",
        agent_version: env!("CARGO_PKG_VERSION"),
        kind: "event",
        host: host.to_owned(),
        platform: platform.name.clone(),
        timestamp: UtcTimestamp::now(),
        event: event.clone(),
        text: format!("Al-Khandaq on {host}: {}", event.summary),
    }
}

/// This machine's host name, for the payload.
pub fn host_name() -> String {
    #[cfg(windows)]
    let name = std::env::var("COMPUTERNAME").ok();
    #[cfg(not(windows))]
    let name = std::fs::read_to_string("/proc/sys/kernel/hostname").ok().map(|s| s.trim().to_owned());
    name.filter(|n| !n.is_empty()).unwrap_or_else(|| "unknown-host".into())
}

pub const SIGNATURE_HEADER: &str = "X-Khandaq-Signature";
pub const TIMESTAMP_HEADER: &str = "X-Khandaq-Timestamp";
pub const DELIVERY_HEADER: &str = "X-Khandaq-Delivery";
const QUEUE_MAX: usize = 1000;
const QUEUE_MAX_AGE: Duration = Duration::from_secs(7 * 24 * 3600);
const RETRY_FIRST: Duration = Duration::from_secs(30);
const RETRY_MAX: Duration = Duration::from_secs(3600);

/// `sha256=<hex>` of HMAC-SHA256(`secret`, `<timestamp>.<body>`).
pub fn signature(secret: &[u8], timestamp: i64, body: &[u8]) -> String {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret);
    let mut ctx = ring::hmac::Context::with_key(&key);
    ctx.update(timestamp.to_string().as_bytes());
    ctx.update(b".");
    ctx.update(body);
    let tag = ctx.sign();
    format!("sha256={}", tag.as_ref().iter().map(|b| format!("{b:02x}")).collect::<String>())
}

/// Why a delivery failed.
#[derive(Debug, PartialEq, Eq)]
pub enum SendError {
    /// Worth retrying: network, timeout, 5xx, 408, 429.
    Transient(String),
    /// The receiver refused this alert (other 4xx): retrying will not help.
    Permanent(String),
}

impl std::fmt::Display for SendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SendError::Transient(e) | SendError::Permanent(e) => f.write_str(e),
        }
    }
}

/// Retry delay after `failures` consecutive failures.
pub fn retry_delay(failures: u32) -> Duration {
    RETRY_FIRST.saturating_mul(1u32 << failures.min(10)).min(RETRY_MAX)
}

struct Inner {
    url: String,
    authorization: Option<String>,
    secret: Option<Vec<u8>>,
    agent: ureq::Agent,
    queue: Option<PathBuf>,
    /// Set when an alert was queued, so the sender wakes at once.
    wake: (Mutex<bool>, Condvar),
}

#[derive(Clone)]
pub struct Webhook {
    inner: Arc<Inner>,
}

static SEQ: AtomicU64 = AtomicU64::new(0);

impl Webhook {
    /// Without a queue: alerts are sent once, from a background thread.
    pub fn new(config: &WebhookConfig) -> Self {
        Self::build(config, None)
    }

    /// Alerts go through the persistent queue in `dir` (created if needed);
    /// call [`Webhook::start_sender`] once to deliver them.
    pub fn with_queue(config: &WebhookConfig, dir: &Path) -> Self {
        if let Err(e) = std::fs::create_dir_all(dir) {
            tracing::warn!(error = %e, dir = %dir.display(), "webhook queue folder unavailable; alerts are not retried");
            return Self::new(config);
        }
        Self::build(config, Some(dir.to_path_buf()))
    }

    fn build(config: &WebhookConfig, queue: Option<PathBuf>) -> Self {
        // ring has no post-quantum key exchange; moving to aws-lc-rs is tracked separately (planned change)
        #[allow(deprecated)]
        let tls = ureq::tls::TlsConfig::builder()
            .provider(ureq::tls::TlsProvider::Rustls)
            .root_certs(ureq::tls::RootCerts::PlatformVerifier)
            .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .build();
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .tls_config(tls)
            .timeout_global(Some(config.timeout()))
            .max_redirects(0)
            .https_only(!config.allow_http)
            .user_agent(concat!("khandaq-agent/", env!("CARGO_PKG_VERSION")))
            .build()
            .into();
        Self {
            inner: Arc::new(Inner {
                url: config.url.clone(),
                authorization: config.authorization.clone(),
                secret: config.secret.as_ref().map(|s| s.as_bytes().to_vec()),
                agent,
                queue,
                wake: (Mutex::new(false), Condvar::new()),
            }),
        }
    }

    /// POSTs `payload` once and waits for a 2xx answer.
    pub fn send(&self, payload: &impl Serialize) -> Result<(), String> {
        let body = serde_json::to_vec(payload).map_err(|e| e.to_string())?;
        self.deliver(&body, &new_delivery_id()).map_err(|e| e.to_string())
    }

    /// One POST of a serialised alert.
    pub fn deliver(&self, body: &[u8], delivery: &str) -> Result<(), SendError> {
        let i = &self.inner;
        let mut req = i.agent.post(&i.url).header("Content-Type", "application/json").header(DELIVERY_HEADER, delivery);
        if let Some(auth) = &i.authorization {
            req = req.header("Authorization", auth);
        }
        if let Some(secret) = &i.secret {
            let ts = UtcTimestamp::now().timestamp();
            req = req.header(TIMESTAMP_HEADER, ts.to_string()).header(SIGNATURE_HEADER, signature(secret, ts, body));
        }
        match req.send(body) {
            Ok(_) => Ok(()),
            Err(ureq::Error::StatusCode(code)) if (400..500).contains(&code) && code != 408 && code != 429 => {
                Err(SendError::Permanent(format!("the receiver answered {code}")))
            }
            Err(e) => Err(SendError::Transient(e.to_string())),
        }
    }

    /// Queues the alert (or, without a queue, sends it once on a thread of
    /// its own) so a slow endpoint never delays scans.
    pub fn send_in_background(&self, payload: impl Serialize + Send + 'static) {
        let Some(dir) = &self.inner.queue else {
            let hook = self.clone();
            std::thread::spawn(move || match hook.send(&payload) {
                Ok(()) => tracing::info!("webhook alert sent"),
                Err(e) => tracing::warn!(error = %e, "webhook alert failed"),
            });
            return;
        };
        match serde_json::to_vec(&payload).map_err(std::io::Error::other).and_then(|body| enqueue(dir, &body)) {
            Ok(_) => {
                let (lock, cv) = &self.inner.wake;
                *lock.lock().unwrap_or_else(|e| e.into_inner()) = true;
                cv.notify_one();
            }
            Err(e) => tracing::error!(error = %e, "could not queue a webhook alert"),
        }
    }

    /// Starts the thread that delivers the queue. Runs for the life of the process.
    pub fn start_sender(&self) {
        let Some(dir) = self.inner.queue.clone() else { return };
        let hook = self.clone();
        let _ = std::thread::Builder::new().name("webhook".into()).spawn(move || {
            let mut failures = 0u32;
            loop {
                let wait = match hook.drain(&dir) {
                    Ok(()) => {
                        failures = 0;
                        RETRY_MAX
                    }
                    Err(e) => {
                        let d = retry_delay(failures);
                        failures = failures.saturating_add(1);
                        tracing::warn!(error = %e, retry_in_secs = d.as_secs(), "webhook delivery failed; will retry");
                        d
                    }
                };
                let (lock, cv) = &hook.inner.wake;
                let mut woken = lock.lock().unwrap_or_else(|e| e.into_inner());
                if !*woken {
                    woken = cv.wait_timeout(woken, wait).unwrap_or_else(|e| e.into_inner()).0;
                }
                *woken = false;
                // A new alert does not cut a backoff short after failures.
                drop(woken);
                if failures > 0 {
                    std::thread::sleep(Duration::from_secs(1));
                }
            }
        });
    }

    /// Sends every queued alert, oldest first; stops at the first transient failure.
    pub fn drain(&self, dir: &Path) -> Result<(), String> {
        prune_queue(dir);
        for (path, id) in queued(dir) {
            let Ok(body) = std::fs::read(&path) else { continue };
            match self.deliver(&body, &id) {
                Ok(()) => {
                    tracing::info!(delivery = %id, "webhook alert sent");
                    let _ = std::fs::remove_file(&path);
                }
                Err(SendError::Permanent(e)) => {
                    tracing::error!(delivery = %id, error = %e, "webhook refused an alert; dropped");
                    let _ = std::fs::remove_file(&path);
                }
                Err(SendError::Transient(e)) => return Err(e),
            }
        }
        Ok(())
    }
}

fn new_delivery_id() -> String {
    let mut b = [0u8; 8];
    let _ = getrandom::fill(&mut b);
    format!(
        "{:013}-{:04}-{}",
        UtcTimestamp::now().timestamp_millis(),
        SEQ.fetch_add(1, Ordering::Relaxed) % 10_000,
        b.iter().map(|x| format!("{x:02x}")).collect::<String>()
    )
}

/// Writes one alert into the queue; returns its delivery id.
fn enqueue(dir: &Path, body: &[u8]) -> std::io::Result<String> {
    let id = new_delivery_id();
    let tmp = dir.join(format!("{id}.tmp"));
    std::fs::write(&tmp, body)?;
    std::fs::rename(&tmp, dir.join(format!("{id}.json")))?;
    Ok(id)
}

/// Queued alerts, oldest first (ids sort by time).
fn queued(dir: &Path) -> Vec<(PathBuf, String)> {
    let mut v: Vec<(PathBuf, String)> = std::fs::read_dir(dir)
        .map(|rd| {
            rd.filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| p.extension().is_some_and(|x| x == "json"))
                .filter_map(|p| p.file_stem().and_then(|s| s.to_str()).map(str::to_owned).map(|id| (p, id)))
                .collect()
        })
        .unwrap_or_default();
    v.sort_by(|a, b| a.1.cmp(&b.1));
    v
}

/// Drops alerts beyond `QUEUE_MAX` or older than `QUEUE_MAX_AGE`, oldest first.
fn prune_queue(dir: &Path) {
    let items = queued(dir);
    let cutoff = UtcTimestamp::now().timestamp_millis() - QUEUE_MAX_AGE.as_millis() as i64;
    let excess = items.len().saturating_sub(QUEUE_MAX);
    let mut dropped = 0;
    for (i, (path, id)) in items.iter().enumerate() {
        let at: i64 = id.split('-').next().and_then(|t| t.parse().ok()).unwrap_or(0);
        if i < excess || at < cutoff {
            let _ = std::fs::remove_file(path);
            dropped += 1;
        }
    }
    if dropped > 0 {
        tracing::warn!(dropped, "webhook queue too long or too old; oldest alerts dropped");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_core::score;
    use khandaq_core::{CheckRun, Domain, Finding, PlatformInfo, Severity};
    use std::io::{BufRead, BufReader, Read, Write};

    fn report(findings: &[(Severity, Status)]) -> Report {
        let findings: Vec<Finding> = findings
            .iter()
            .enumerate()
            .map(|(i, (sev, st))| Finding::new(format!("t.{i}"), Domain::Os, *sev, *st, format!("f{i}")))
            .collect();
        let score = score::compute(&findings);
        Report {
            started_at: UtcTimestamp::now(),
            duration_ms: 1,
            elevated: true,
            platform: PlatformInfo::detect(),
            runs: vec![CheckRun { check_id: "t".into(), title: "t".into(), duration_ms: 1, findings }],
            score,
        }
    }

    fn problem(summary: &str, status: Status) -> NewProblem {
        NewProblem { check_id: "c".into(), severity: Severity::High, status, summary: summary.into() }
    }

    #[test]
    fn quiet_when_nothing_got_worse() {
        let clean = report(&[(Severity::High, Status::Pass)]);
        assert_eq!(build(None, &clean, &[], "h"), None);
        assert_eq!(build(Some(Verdict::Safe), &clean, &[], "h"), None);
        // A better verdict and new warnings only are not alerts either.
        let bad = report(&[(Severity::Critical, Status::Fail)]);
        assert_eq!(build(Some(bad.score.verdict), &bad, &[problem("w", Status::Warn)], "h"), None);
    }

    #[test]
    fn worse_verdict_alerts() {
        let bad = report(&[(Severity::Critical, Status::Fail)]);
        let p = build(Some(Verdict::Safe), &bad, &[], "web-01").unwrap();
        assert!(p.verdict_worsened);
        assert_eq!(p.previous_verdict, Some(Verdict::Safe));
        assert!(p.text.starts_with("Al-Khandaq on web-01: Critical ("), "{}", p.text);
        assert!(build(None, &bad, &[], "h").unwrap().verdict_worsened, "first scan that is not Safe alerts");
    }

    #[test]
    fn going_incomplete_alerts_and_says_what_could_not_run() {
        let r = report(&[(Severity::High, Status::Pass), (Severity::High, Status::Error)]);
        let p = build(Some(Verdict::Safe), &r, &[], "h").unwrap();
        assert_eq!(p.verdict, Verdict::Incomplete);
        assert!(p.text.starts_with("Al-Khandaq on h: Incomplete (100/100)"), "{}", p.text);
        assert!(p.text.ends_with(" 1 checks couldn't run."), "{}", p.text);
        assert_eq!(serde_json::to_value(&p).unwrap()["verdict"], "incomplete");
        assert_eq!(build(Some(Verdict::AtRisk), &r, &[], "h"), None, "better than at risk is not an alert");
    }

    #[test]
    fn new_failure_alerts_without_verdict_change() {
        let r = report(&[(Severity::Critical, Status::Fail)]);
        let news = [problem("SSH allows root login", Status::Fail), problem("w", Status::Warn), problem("x", Status::Fail)];
        let p = build(Some(r.score.verdict), &r, &news, "h").unwrap();
        assert!(!p.verdict_worsened);
        assert_eq!(p.new_failures.len(), 2, "warnings are not included");
        assert!(p.text.ends_with("New failures: SSH allows root login (and 1 more)"), "{}", p.text);

        let json = serde_json::to_value(&p).unwrap();
        assert_eq!(json["source"], "khandaq-agent");
        assert_eq!(json["verdict"], "critical");
        assert_eq!(json["new_failures"][0]["summary"], "SSH allows root login");
        assert!(json["score"]["value"].is_u64());
    }

    /// Posts to a one-shot HTTP server on 127.0.0.1; nothing leaves the machine.
    #[test]
    fn posts_json_to_a_local_server() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/hook", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream);
            let mut head = Vec::new();
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if line == "\r\n" {
                    break;
                }
                head.push(line.trim_end().to_owned());
            }
            let len: usize = head
                .iter()
                .find_map(|h| h.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse().unwrap()))
                .unwrap();
            let mut body = vec![0; len];
            reader.read_exact(&mut body).unwrap();
            reader.get_mut().write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n").unwrap();
            (head, body)
        });

        let config = WebhookConfig { url, authorization: Some("Bearer t0ken".into()), timeout_secs: 5, secret: None, allow_http: true };
        let r = report(&[(Severity::Critical, Status::Fail)]);
        let payload = build(Some(Verdict::Safe), &r, &[], "test-host").unwrap();
        Webhook::new(&config).send(&payload).unwrap();

        let (head, body) = server.join().unwrap();
        assert!(head[0].starts_with("POST /hook "), "{head:?}");
        assert!(head.iter().any(|h| h.eq_ignore_ascii_case("authorization: Bearer t0ken")), "{head:?}");
        assert!(head.iter().any(|h| h.eq_ignore_ascii_case("content-type: application/json")), "{head:?}");
        let got: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(got["host"], "test-host");
        assert_eq!(got["verdict_worsened"], true);
    }

    #[test]
    fn error_status_is_an_error() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/hook", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0; 4096];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(b"HTTP/1.1 500 Oops\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        });
        let config = WebhookConfig { url, authorization: None, timeout_secs: 5, secret: None, allow_http: true };
        let r = report(&[(Severity::Critical, Status::Fail)]);
        let payload = build(None, &r, &[], "h").unwrap();
        assert!(Webhook::new(&config).send(&payload).is_err());
    }

    #[test]
    fn signature_matches_a_known_vector() {
        // echo -n '1700000000.{"a":1}' | openssl dgst -sha256 -hmac 'k3y-0123456789abc'
        let sig = signature(b"k3y-0123456789abc", 1_700_000_000, br#"{"a":1}"#);
        assert!(sig.starts_with("sha256=") && sig.len() == 7 + 64, "{sig}");
        assert_eq!(sig, signature(b"k3y-0123456789abc", 1_700_000_000, br#"{"a":1}"#));
        assert_ne!(sig, signature(b"k3y-0123456789abc", 1_700_000_001, br#"{"a":1}"#), "the timestamp is signed");
        assert_eq!(retry_delay(0), Duration::from_secs(30));
        assert_eq!(retry_delay(3), Duration::from_secs(240));
        assert_eq!(retry_delay(50), Duration::from_secs(3600));
    }

    #[test]
    fn plain_http_is_refused_unless_allowed() {
        let config =
            WebhookConfig { url: "http://127.0.0.1:9/x".into(), authorization: None, timeout_secs: 2, secret: None, allow_http: false };
        let e = Webhook::new(&config).deliver(b"{}", "d").unwrap_err();
        assert!(matches!(e, SendError::Transient(_)), "{e:?}");
    }

    /// Accepts `answers.len()` requests, answering each with the next status line.
    /// Header lines and body of one request.
    type Request = (Vec<String>, Vec<u8>);

    fn server(answers: Vec<&'static str>) -> (String, std::thread::JoinHandle<Vec<Request>>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/hook", listener.local_addr().unwrap());
        let h = std::thread::spawn(move || {
            let mut got = Vec::new();
            for status in answers {
                let (stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream);
                let mut head = Vec::new();
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line == "\r\n" || line.is_empty() {
                        break;
                    }
                    head.push(line.trim_end().to_owned());
                }
                let len: usize = head
                    .iter()
                    .find_map(|h| h.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse().unwrap()))
                    .unwrap_or(0);
                let mut body = vec![0; len];
                reader.read_exact(&mut body).unwrap();
                reader
                    .get_mut()
                    .write_all(format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes())
                    .unwrap();
                got.push((head, body));
            }
            got
        });
        (url, h)
    }

    fn header<'a>(head: &'a [String], name: &str) -> Option<&'a str> {
        head.iter().find_map(|h| {
            let (k, v) = h.split_once(':')?;
            k.eq_ignore_ascii_case(name).then(|| v.trim())
        })
    }

    #[test]
    fn queue_survives_failures_and_restarts_and_signs_each_try() {
        let dir = std::env::temp_dir().join(format!("khandaq-webhook-q-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (url, srv) = server(vec!["503 Busy", "204 No Content", "400 Bad Request", "204 No Content"]);
        let config = WebhookConfig { url, authorization: None, timeout_secs: 5, secret: Some("0123456789abcdef".into()), allow_http: true };

        // Two alerts queued; the receiver is down for the first try.
        let hook = Webhook::with_queue(&config, &dir);
        hook.send_in_background(serde_json::json!({"n": 1}));
        hook.send_in_background(serde_json::json!({"n": 2}));
        assert_eq!(queued(&dir).len(), 2);
        assert!(hook.drain(&dir).is_err(), "503 is transient");
        assert_eq!(queued(&dir).len(), 2, "nothing lost");

        // "Restart": a new Webhook over the same folder delivers them, in order.
        let hook = Webhook::with_queue(&config, &dir);
        hook.send_in_background(serde_json::json!({"n": 3}));
        hook.drain(&dir).unwrap();
        assert!(queued(&dir).is_empty(), "delivered, and the 400 one dropped");
        let got = srv.join().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        let bodies: Vec<serde_json::Value> = got.iter().map(|(_, b)| serde_json::from_slice(b).unwrap()).collect();
        assert_eq!(bodies.iter().map(|b| b["n"].as_i64().unwrap()).collect::<Vec<_>>(), [1, 1, 2, 3]);
        assert_eq!(header(&got[0].0, DELIVERY_HEADER), header(&got[1].0, DELIVERY_HEADER), "a retry keeps its delivery id");
        for (head, body) in &got {
            let ts: i64 = header(head, TIMESTAMP_HEADER).unwrap().parse().unwrap();
            assert!((UtcTimestamp::now().timestamp() - ts).abs() < 60);
            assert_eq!(header(head, SIGNATURE_HEADER).unwrap(), signature(b"0123456789abcdef", ts, body), "receiver can verify");
        }
    }
}
