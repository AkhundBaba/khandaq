//! Agent configuration: `/etc/khandaq/agent.toml` on Linux,
//! `agent.toml` next to `khandaq-agent.exe` on Windows, normally
//! `%ProgramFiles%\Al-Khandaq\agent.toml` (`run --config` overrides).
//!
//! Everything is optional and a missing file means defaults. There are three
//! sections: `[webhook]`, `[licence]` (see `licence.rs`) and `[fleet]`. The
//! outbound webhook is off unless `url` is set:
//!
//! ```toml
//! [webhook]
//! url = "https://hooks.example.com/khandaq"
//! # Optional: sent verbatim as the Authorization header.
//! authorization = "Bearer change-me"
//! # Optional, default 10.
//! timeout_secs = 10
//! # Optional: HMAC-SHA256 key; each POST then carries
//! # `X-Khandaq-Signature: sha256=<hex of HMAC(secret, timestamp + "." + body)>`
//! # and `X-Khandaq-Timestamp` (see docs/siem.md).
//! secret = "change-me-too-16+"
//! # Plain http:// is refused unless this is true (lab use only).
//! allow_http = false
//! ```
//!
//! SIEM outputs besides the webhook (see docs/siem.md):
//!
//! ```toml
//! [syslog]
//! server = "siem.example:6514"   # host:port
//! transport = "tls"              # udp (default port 514), tcp (514) or tls (6514)
//! facility = 13                  # RFC 5424 facility, default 13 (log audit)
//! # TLS only, optional: trust this server certificate (SHA-256 of the DER, hex)
//! # in addition to the operating system's roots.
//! fingerprint = "..."
//!
//! [event_log]
//! enabled = true                 # Windows Event Log "Al-Khandaq" (default on)
//! ```
//!
//! Organisation policy (Group Policy / Intune / `/etc/khandaq/policy.d`) is
//! laid over this file key by key; see `khandaq_core::managed`.
//!
//! The installers may also write a `[fleet]` section (`FLEET_URL=` and
//! `ENROLL_TOKEN=` for the MSI, `/FLEET_URL=` for Inno, or by hand on Linux). It is parsed
//! and validated so the file stays valid, but nothing uses it until the agent
//! is wired to `khandaq-fleet-client`:
//!
//! ```toml
//! [fleet]
//! server_url = "https://fleet.example:8443"
//! enroll_token = "kqe_..."
//! # Optional: pin a self-signed server certificate (SHA-256, hex).
//! fingerprint = "..."
//! ```
//!
//! The installers may also write a licence key (`LICENCE_KEY=` on the MSI
//! command line). The agent uses it unless a licence installed through the
//! app or `khandaq licence install` runs longer (see `licence`):
//!
//! ```toml
//! [licence]
//! key = "KQL1...."
//! ```
//!
//! Operations settings, all optional (defaults shown):
//!
//! ```toml
//! [network]
//! # Every HTTP request the agent makes (webhook, KEV and ClamAV downloads,
//! # fleet) goes through this proxy. Exported to the agent process as
//! # HTTPS_PROXY/HTTP_PROXY (and NO_PROXY from `no_proxy`); unset, the
//! # agent honours those variables from its own environment.
//! proxy = "http://proxy.example:3128"
//! no_proxy = "localhost,.corp.example"
//! # Optional NVD API key (free from nvd.nist.gov): `sw.vuln.apps` may then
//! # ask NVD ten times as fast. Exported as KHANDAQ_NVD_API_KEY.
//! nvd_api_key = "..."
//!
//! [retention]
//! history_days = 90     # scan history
//! event_days = 30       # monitor events, and at most event_rows of them
//! event_rows = 10000
//! audit_days = 0        # action audit log; 0 keeps it for ever
//! db_max_mb = 512       # khandaq.db ceiling: oldest history goes first
//! log_days = 14         # daily log files kept
//! log_file_mb = 50      # one day's log stops growing at this size
//! quarantine_mb = 2048  # os.health.footprint warns above this; quarantined files are never deleted by themselves
//!
//! [schedule]
//! boot_delay_secs = 420     # first scan after a boot waits this long (default: 5-10 min)
//! low_priority = true       # scans run at background / EcoQoS priority (nice + idle I/O on Linux)
//! defer_on_battery = true   # heavy checks wait for mains power, at most 24 h
//!
//! [security]
//! # Where files are parsed for the antivirus: "require" a sandboxed scan
//! # worker (default on Windows and Linux: if none starts, files are not
//! # scanned and "Scanning is paused" is raised), "prefer" it and fall back
//! # to parsing in the agent (default on macOS), or "off" (in the agent).
//! scan_worker = "require"
//! ```
//!
//! Al-Khandaq's own updates (`packaging/UPDATES.md`), all optional:
//!
//! ```toml
//! [update]
//! enabled = true          # false: never self-update (content still updates)
//! # "notify": show the update and ask; "security": security releases install
//! # in the maintenance window, others ask; "auto": every release installs in
//! # the window. Unset: "security" at home, "notify" when the computer is
//! # managed (Group Policy / Intune / policy.d, or a [fleet] section).
//! mode = "notify"
//! channel = "stable"
//! url = "https://downloads.al-khandaq.com/al-khandaq"
//! # A local mirror for both channels: https://, http:// or a folder / UNC
//! # path holding the same layout. Everything is still signature-checked.
//! mirror = '\\fileserver\khandaq-mirror'
//! content = true          # the daily signed content bundle
//! check_hours = 6         # how often both channels are checked (1-168)
//! health_timeout_secs = 600  # the new version must heartbeat within this, or it is rolled back
//! # Extra check on Windows packages: the Authenticode signer's subject CN.
//! # The certificate itself is pinned in the build (keys/authenticode.sha256).
//! publisher = "Akhund Baba"
//! ```
//!
//! Development builds only (debug, or the `dev-updates` feature): extra
//! trusted keys and unsigned packages, for testing a channel end to end.
//! Release builds refuse a file that sets them.
//!
//! ```toml
//! dev_release_keys = ["<base64 public key>"]
//! dev_content_keys = ["<base64 public key>"]
//! dev_timestamp_keys = ["<base64 public key>"]
//! dev_allow_unsigned = true
//! dev_simulate_install = true   # the upgrade helper logs installer commands instead of running them
//! ```
//!
//! A file that cannot be read or parsed is not silently ignored: the agent
//! runs on defaults and reports an `agent.config.invalid` finding (Fail)
//! naming the problem until the file is fixed.
//!
//! The file may hold a secret, so keep it readable by root (Administrators) only.

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;

#[derive(Debug, Default, Clone, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub webhook: Option<WebhookConfig>,
    /// Accepted so installer-written fleet settings do not invalidate the file.
    #[allow(dead_code)]
    pub fleet: Option<FleetConfig>,
    pub licence: Option<LicenceConfig>,
    pub network: NetworkConfig,
    pub retention: RetentionConfig,
    pub schedule: ScheduleConfig,
    pub update: UpdateConfig,
    pub syslog: Option<SyslogConfig>,
    pub event_log: EventLogConfig,
    pub security: SecurityConfig,
    pub privacy: PrivacyConfig,
}

/// `[privacy]`: what leaves this computer about people.
#[derive(Debug, Default, Clone, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PrivacyConfig {
    /// Include the remote party of an incoming TeamViewer / AnyDesk session
    /// (name, ID) and the local account in what the SIEM, syslog, webhook,
    /// fleet and reports receive. Off by default: they get "N incoming
    /// sessions, the last on <date>". The person at this computer always sees them.
    pub share_remote_party: bool,
    /// Set: the administrator's answer on sending installed programs' names
    /// and versions to NVD, and the app cannot change it. Unset: the choice
    /// made in the app applies, and no choice means no.
    pub nvd_lookups: Option<bool>,
    /// Set: whether exports, webhook and syslog lose usernames, profile paths
    /// and the host name, and the app cannot change it. Unset: the app's choice.
    pub redact_identifiers: Option<bool>,
}

pub const DEFAULT_UPDATE_URL: &str = khandaq_core::privacy::connections::UPDATES.url;

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UpdateConfig {
    pub enabled: bool,
    /// `notify`, `security` or `auto`; `None`: chosen by who manages the computer.
    pub mode: Option<String>,
    pub channel: String,
    pub url: String,
    pub mirror: Option<String>,
    pub content: bool,
    pub check_hours: u32,
    pub health_timeout_secs: u64,
    pub publisher: Option<String>,
    pub dev_release_keys: Vec<String>,
    pub dev_content_keys: Vec<String>,
    pub dev_timestamp_keys: Vec<String>,
    pub dev_allow_unsigned: bool,
    pub dev_simulate_install: bool,
}

impl Default for UpdateConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            mode: None,
            channel: "stable".into(),
            url: DEFAULT_UPDATE_URL.into(),
            mirror: None,
            content: true,
            check_hours: 6,
            health_timeout_secs: 600,
            publisher: None,
            dev_release_keys: Vec::new(),
            dev_content_keys: Vec::new(),
            dev_timestamp_keys: Vec::new(),
            dev_allow_unsigned: false,
            dev_simulate_install: false,
        }
    }
}

/// Builds that honour the `dev_*` update settings.
pub const DEV_UPDATES: bool = cfg!(any(debug_assertions, feature = "dev-updates"));

impl UpdateConfig {
    fn validate(&self) -> Result<(), String> {
        if let Some(m) = &self.mode
            && !matches!(m.as_str(), "notify" | "security" | "auto")
        {
            return Err(format!("update.mode must be \"notify\", \"security\" or \"auto\", got {m:?}"));
        }
        if self.channel.is_empty() || !self.channel.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return Err(format!("update.channel {:?} must be letters, digits and dashes", self.channel));
        }
        if !self.url.to_ascii_lowercase().starts_with("https://") {
            return Err(format!("update.url must be an https URL, got {:?}", self.url));
        }
        if !(1..=168).contains(&self.check_hours) {
            return Err("update.check_hours must be 1 to 168".into());
        }
        if !(60..=3600).contains(&self.health_timeout_secs) {
            return Err("update.health_timeout_secs must be 60 to 3600".into());
        }
        let dev = !self.dev_release_keys.is_empty()
            || !self.dev_content_keys.is_empty()
            || !self.dev_timestamp_keys.is_empty()
            || self.dev_allow_unsigned
            || self.dev_simulate_install;
        if dev && !DEV_UPDATES {
            return Err("update.dev_* settings are for development builds only".into());
        }
        for k in self.dev_release_keys.iter().chain(&self.dev_content_keys).chain(&self.dev_timestamp_keys) {
            if khandaq_licence::PublicKey::from_base64(k, true).is_none() {
                return Err(format!("update.dev_*_keys: {k:?} is not a base64 Ed25519 public key"));
            }
        }
        Ok(())
    }

    /// The install policy in effect: the configured mode, else `security`
    /// at home and `notify` on a managed computer.
    pub fn effective_mode(&self, managed: bool) -> String {
        self.mode.clone().unwrap_or_else(|| if managed { "notify" } else { "security" }.into())
    }

    /// The base both channels are read from: the mirror if set.
    pub fn base(&self) -> &str {
        self.mirror.as_deref().unwrap_or(&self.url)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SyslogTransport {
    #[default]
    Udp,
    Tcp,
    Tls,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyslogConfig {
    /// `host:port`; the port defaults to 514 (6514 for TLS).
    pub server: String,
    #[serde(default)]
    pub transport: SyslogTransport,
    #[serde(default = "default_facility")]
    pub facility: u8,
    #[serde(default)]
    pub fingerprint: Option<String>,
}

fn default_facility() -> u8 {
    13
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EventLogConfig {
    pub enabled: bool,
}

impl Default for EventLogConfig {
    fn default() -> Self {
        Self { enabled: true }
    }
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SecurityConfig {
    pub scan_worker: khandaq_av::worker::Mode,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self { scan_worker: default_scan_worker() }
    }
}

/// Fail closed on every platform: a file is never parsed in the privileged
/// agent unless an admin chose `prefer` or `off`.
pub fn default_scan_worker() -> khandaq_av::worker::Mode {
    khandaq_av::worker::Mode::Require
}

#[derive(Debug, Default, Clone, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NetworkConfig {
    /// `http://host:port`, `https://...` or `socks5://...`; user:password@ allowed.
    pub proxy: Option<String>,
    /// Comma-separated hosts or `.domain` suffixes that bypass the proxy.
    pub no_proxy: Option<String>,
    /// NVD CVE API key for `sw.vuln.apps` (optional).
    pub nvd_api_key: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RetentionConfig {
    pub history_days: u32,
    pub event_days: u32,
    pub event_rows: u32,
    /// 0: keep the audit log for ever.
    pub audit_days: u32,
    pub db_max_mb: u32,
    pub log_days: u32,
    pub log_file_mb: u32,
    /// Quarantine size reported as too large by `os.health.footprint`. Nothing is
    /// deleted automatically: a quarantined file may be a false positive to restore.
    pub quarantine_mb: u32,
}

impl Default for RetentionConfig {
    fn default() -> Self {
        Self {
            history_days: 90,
            event_days: 30,
            event_rows: 10_000,
            audit_days: 0,
            db_max_mb: 512,
            log_days: 14,
            log_file_mb: 50,
            quarantine_mb: 2048,
        }
    }
}

impl RetentionConfig {
    fn validate(&self) -> Result<(), String> {
        let at_least = |name: &str, v: u32, min: u32| {
            if v < min { Err(format!("retention.{name} must be at least {min}, got {v}")) } else { Ok(()) }
        };
        at_least("history_days", self.history_days, 1)?;
        at_least("event_days", self.event_days, 1)?;
        at_least("event_rows", self.event_rows, 100)?;
        at_least("db_max_mb", self.db_max_mb, 16)?;
        at_least("log_days", self.log_days, 1)?;
        at_least("log_file_mb", self.log_file_mb, 1)?;
        at_least("quarantine_mb", self.quarantine_mb, 64)?;
        Ok(())
    }

    pub fn db_max_bytes(&self) -> u64 {
        u64::from(self.db_max_mb) * 1024 * 1024
    }

    pub fn log_file_bytes(&self) -> u64 {
        u64::from(self.log_file_mb) * 1024 * 1024
    }
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ScheduleConfig {
    /// Seconds the first scan waits after the machine starts; `None` picks
    /// 5-10 minutes. Not applied when the agent (re)starts long after boot.
    pub boot_delay_secs: Option<u64>,
    pub low_priority: bool,
    pub defer_on_battery: bool,
}

impl Default for ScheduleConfig {
    fn default() -> Self {
        Self { boot_delay_secs: None, low_priority: true, defer_on_battery: true }
    }
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LicenceConfig {
    /// A licence key (`KQL1....`); checked when the agent starts.
    pub key: String,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
pub struct FleetConfig {
    pub server_url: String,
    #[serde(default)]
    pub enroll_token: Option<String>,
    #[serde(default)]
    pub fingerprint: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookConfig {
    pub url: String,
    #[serde(default)]
    pub authorization: Option<String>,
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
    /// HMAC-SHA256 signing key.
    #[serde(default)]
    pub secret: Option<String>,
    /// Accept a plain `http://` URL.
    #[serde(default)]
    pub allow_http: bool,
}

fn default_timeout() -> u64 {
    10
}

impl WebhookConfig {
    pub fn timeout(&self) -> Duration {
        Duration::from_secs(self.timeout_secs.clamp(1, 120))
    }
}

/// `agent.toml` next to `khandaq-agent.exe` (`%ProgramFiles%\Al-Khandaq`).
/// Not in the data folder: that is created by the agent itself at its first
/// start (see `paths`), so setup has nowhere safe to put a file there, and
/// Program Files is a folder only administrators can change.
#[cfg(windows)]
pub fn default_path() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join("agent.toml")))
        .unwrap_or_else(|| PathBuf::from(r"C:\Program Files\Al-Khandaq\agent.toml"))
}

#[cfg(not(windows))]
pub fn default_path() -> PathBuf {
    PathBuf::from("/etc/khandaq/agent.toml")
}

impl Config {
    pub fn parse(text: &str) -> Result<Self, String> {
        let config: Config = toml::from_str(text).map_err(|e| e.to_string())?;
        config.validate_outputs()?;
        if let Some(f) = &config.fleet
            && !f.server_url.to_ascii_lowercase().starts_with("https://")
        {
            return Err(format!("fleet.server_url must be an https URL, got {:?}", f.server_url));
        }
        if let Some(p) = &config.network.proxy {
            ureq::Proxy::new(p).map_err(|e| format!("network.proxy {:?} is not a proxy URL: {e}", redact_userinfo(p)))?;
        }
        config.retention.validate()?;
        config.update.validate()?;
        if config.schedule.boot_delay_secs.is_some_and(|s| s > 3600) {
            return Err("schedule.boot_delay_secs must be at most 3600".into());
        }
        Ok(config)
    }

    /// Checks the webhook and syslog settings (also after policy is applied).
    pub fn validate_outputs(&self) -> Result<(), String> {
        if let Some(w) = &self.webhook {
            let lower = w.url.to_ascii_lowercase();
            if lower.starts_with("http://") && !w.allow_http {
                return Err(format!("webhook.url must be https (set webhook.allow_http = true to allow {:?})", w.url));
            }
            if !lower.starts_with("https://") && !lower.starts_with("http://") {
                return Err(format!("webhook.url must be an https URL, got {:?}", w.url));
            }
            if w.secret.as_deref().is_some_and(|s| s.len() < 16) {
                return Err("webhook.secret must be at least 16 characters".into());
            }
        }
        if let Some(s) = &self.syslog {
            crate::siem::syslog::parse_server(&s.server, s.transport).map_err(|e| format!("syslog.server: {e}"))?;
            if s.facility > 23 {
                return Err(format!("syslog.facility must be 0..23, got {}", s.facility));
            }
            if s.fingerprint.as_deref().is_some_and(|f| crate::siem::syslog::parse_fingerprint(f).is_none()) {
                return Err("syslog.fingerprint must be 64 hex digits (SHA-256)".into());
            }
        }
        Ok(())
    }

    /// Lays organisation policy over this file, key by key. A managed value
    /// that would make the result invalid is dropped (and returned as a
    /// problem) so a bad policy cannot switch an output off by accident.
    pub fn apply_policy(&mut self, p: &khandaq_core::managed::ManagedPolicy) -> Vec<String> {
        let mut problems = Vec::new();
        if let Some(proxy) = &p.network.proxy {
            match ureq::Proxy::new(proxy) {
                Ok(_) => self.network.proxy = Some(proxy.clone()),
                Err(e) => problems.push(format!("policy network.proxy ignored: {e}")),
            }
        }
        if let Some(n) = &p.network.no_proxy {
            self.network.no_proxy = Some(n.clone());
        }
        let r = &p.retention;
        let mut retention = self.retention.clone();
        for (field, v) in [
            (&mut retention.history_days, r.history_days),
            (&mut retention.event_days, r.event_days),
            (&mut retention.audit_days, r.audit_days),
            (&mut retention.log_days, r.log_days),
            (&mut retention.db_max_mb, r.db_max_mb),
        ] {
            if let Some(v) = v {
                *field = v;
            }
        }
        match retention.validate() {
            Ok(()) => self.retention = retention,
            Err(e) => problems.push(format!("policy [retention] ignored: {e}")),
        }

        let w = &p.webhook;
        if w.url.is_some() || self.webhook.is_some() {
            let before = self.webhook.clone();
            let mut hook = self.webhook.clone().unwrap_or(WebhookConfig {
                url: String::new(),
                authorization: None,
                timeout_secs: default_timeout(),
                secret: None,
                allow_http: false,
            });
            if let Some(u) = &w.url {
                hook.url = u.clone();
            }
            if let Some(a) = &w.authorization {
                hook.authorization = Some(a.clone());
            }
            if let Some(s) = &w.secret {
                hook.secret = Some(s.clone());
            }
            if let Some(b) = w.allow_http {
                hook.allow_http = b;
            }
            if let Some(t) = w.timeout_secs {
                hook.timeout_secs = t;
            }
            self.webhook = (!hook.url.is_empty()).then_some(hook);
            if let Err(e) = self.validate_outputs() {
                problems.push(format!("policy [webhook] ignored: {e}"));
                self.webhook = before;
            }
        }

        let s = &p.syslog;
        if s.server.is_some() || (self.syslog.is_some() && (s.transport.is_some() || s.facility.is_some() || s.fingerprint.is_some())) {
            let before = self.syslog.clone();
            let mut sys = self.syslog.clone().unwrap_or(SyslogConfig {
                server: String::new(),
                transport: SyslogTransport::default(),
                facility: default_facility(),
                fingerprint: None,
            });
            if let Some(v) = &s.server {
                sys.server = v.clone();
            }
            match s.transport.as_deref().map(str::to_ascii_lowercase).as_deref() {
                None => {}
                Some("udp") => sys.transport = SyslogTransport::Udp,
                Some("tcp") => sys.transport = SyslogTransport::Tcp,
                Some("tls") => sys.transport = SyslogTransport::Tls,
                Some(other) => problems.push(format!("policy syslog.transport {other:?} ignored (udp, tcp or tls)")),
            }
            if let Some(f) = s.facility {
                sys.facility = f;
            }
            if let Some(f) = &s.fingerprint {
                sys.fingerprint = Some(f.clone());
            }
            self.syslog = (!sys.server.is_empty()).then_some(sys);
            if let Err(e) = self.validate_outputs() {
                problems.push(format!("policy [syslog] ignored: {e}"));
                self.syslog = before;
            }
        }
        if let Some(e) = p.event_log.enabled {
            self.event_log.enabled = e;
        }
        problems
    }

    /// Loads `path`. A missing file gives defaults. An unreadable or invalid
    /// one also gives defaults, so a typo cannot stop the agent, and the
    /// reason comes back as the second value for the `agent.config.invalid`
    /// finding.
    pub fn load_checked(path: &Path) -> (Self, Option<String>) {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return (Self::default(), None),
            Err(e) => {
                tracing::error!(error = %e, path = %path.display(), "cannot read config; using defaults");
                return (Self::default(), Some(format!("cannot read {}: {e}", path.display())));
            }
        };
        match Self::parse(&text) {
            Ok(c) => (c, None),
            Err(e) => {
                tracing::error!(error = %e, path = %path.display(), "invalid config; using defaults");
                (Self::default(), Some(e))
            }
        }
    }

    /// Points every HTTP client of this process (they all use ureq's
    /// default, which reads these variables) at `[network] proxy`.
    pub fn apply_proxy(&self) {
        khandaq_core::privacy::set_share_remote_party(self.privacy.share_remote_party);
        // Unset: the choice saved from the app (`privacy_settings`) applies.
        if let Some(allowed) = self.privacy.nvd_lookups {
            khandaq_core::privacy::set_nvd_lookups(allowed);
        }
        if let Some(on) = self.privacy.redact_identifiers {
            khandaq_core::privacy::set_redact_identifiers(on);
        }
        if let Some(key) = self.network.nvd_api_key.as_deref().map(str::trim).filter(|k| !k.is_empty()) {
            // SAFETY: as below, at start before other threads exist.
            unsafe { std::env::set_var(khandaq_software::vulns::nvd::API_KEY_ENV, key) };
        }
        let Some(proxy) = &self.network.proxy else { return };
        // SAFETY: called once at start, before the threads that make HTTP
        // requests (monitors, webhook, checks) exist; nothing else in the
        // agent writes the environment.
        unsafe {
            std::env::set_var("HTTPS_PROXY", proxy);
            std::env::set_var("HTTP_PROXY", proxy);
            if let Some(no) = &self.network.no_proxy {
                std::env::set_var("NO_PROXY", no);
            }
        }
        tracing::info!(proxy = %redact_userinfo(proxy), "HTTP requests use the configured proxy");
    }
}

/// `scheme://user:pass@host` becomes `scheme://***@host`, for logs and diagnostics.
pub fn redact_userinfo(url: &str) -> String {
    match (url.find("://"), url.rfind('@')) {
        (Some(s), Some(at)) if at > s => format!("{}***{}", &url[..s + 3], &url[at..]),
        _ => url.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_config_has_no_webhook() {
        assert_eq!(Config::parse("").unwrap(), Config::default());
        assert!(Config::load_checked(Path::new("/definitely/not/here/agent.toml")).0.webhook.is_none());
    }

    #[test]
    fn the_scan_worker_is_required_by_default_and_prefer_stays_available() {
        use khandaq_av::worker::Mode;
        let default = Config::parse("").unwrap().security.scan_worker;
        assert_eq!(default, Mode::Require);
        assert_eq!(Config::parse("[security]\n").unwrap().security.scan_worker, Mode::Require);
        assert_eq!(default, default_scan_worker());
        let mode = |m: &str| Config::parse(&format!("[security]\nscan_worker = \"{m}\"\n")).map(|c| c.security.scan_worker);
        assert_eq!(mode("prefer"), Ok(Mode::Prefer));
        assert_eq!(mode("off"), Ok(Mode::Off));
        assert_eq!(mode("require"), Ok(Mode::Require));
        assert!(mode("maybe").is_err());
    }

    #[test]
    fn webhook_section_parses_with_defaults() {
        let c = Config::parse("[webhook]\nurl = \"https://example.invalid/hook\"\n").unwrap();
        let w = c.webhook.unwrap();
        assert_eq!(w.url, "https://example.invalid/hook");
        assert_eq!(w.authorization, None);
        assert_eq!(w.timeout(), Duration::from_secs(10));
    }

    #[test]
    fn fleet_section_is_accepted() {
        let c = Config::parse(
            "[fleet]
server_url=\"https://fleet.example:8443\"
enroll_token=\"kqe_x\"
",
        )
        .unwrap();
        let f = c.fleet.unwrap();
        assert_eq!(f.server_url, "https://fleet.example:8443");
        assert_eq!(f.enroll_token.as_deref(), Some("kqe_x"));
        assert!(
            Config::parse(
                "[fleet]
server_url=\"http://x\"
"
            )
            .is_err()
        );
    }

    #[test]
    fn licence_section_parses() {
        let c = Config::parse(
            "[licence]
key=\"KQL1.a.b\"
",
        )
        .unwrap();
        assert_eq!(c.licence.unwrap().key, "KQL1.a.b");
        assert!(
            Config::parse(
                "[licence]
key=\"x\"
expires=\"never\"
"
            )
            .is_err()
        );
    }

    #[test]
    fn operations_sections_parse_and_validate() {
        let c = Config::parse(
            "[network]\nproxy = \"http://u:p@proxy.example:3128\"\nno_proxy = \"localhost\"\n[retention]\naudit_days = 365\n[schedule]\nboot_delay_secs = 60\ndefer_on_battery = false\n",
        )
        .unwrap();
        assert_eq!(c.network.proxy.as_deref(), Some("http://u:p@proxy.example:3128"));
        assert_eq!(c.retention.audit_days, 365);
        assert_eq!(c.retention.history_days, 90, "unset fields keep their defaults");
        assert_eq!(c.schedule.boot_delay_secs, Some(60));
        assert!(!c.schedule.defer_on_battery && c.schedule.low_priority);
        assert!(Config::parse("[retention]\ndb_max_mb = 1\n").is_err());
        assert!(Config::parse("[retention]\nhistory = 3\n").is_err());
        assert!(Config::parse("[network]\nproxy = \"not a url at all\"\n").is_err());
        assert!(Config::parse("[schedule]\nboot_delay_secs = 99999\n").is_err());
        assert_eq!(redact_userinfo("http://u:p@proxy:3128"), "http://***@proxy:3128");
        assert_eq!(redact_userinfo("http://proxy:3128"), "http://proxy:3128");
    }

    #[test]
    fn update_section_parses_and_validates() {
        let c = Config::parse("[update]\nenabled = false\nmode = \"auto\"\nmirror = 'D:/mirror'\ncheck_hours = 12\n").unwrap();
        assert!(!c.update.enabled);
        assert_eq!(c.update.mode.as_deref(), Some("auto"));
        assert_eq!(c.update.effective_mode(true), "auto", "an explicit mode wins");
        let home = Config::parse("").unwrap().update;
        assert_eq!((home.effective_mode(false).as_str(), home.effective_mode(true).as_str()), ("security", "notify"));
        assert!(Config::parse("[update]\nmode = \"security\"\n").is_ok());
        assert_eq!(c.update.base(), "D:/mirror");
        assert_eq!(Config::parse("").unwrap().update.base(), DEFAULT_UPDATE_URL);
        assert!(Config::parse("[update]\nmode = \"always\"\n").is_err());
        assert!(Config::parse("[update]\nurl = \"http://plain\"\n").is_err());
        assert!(Config::parse("[update]\ncheck_hours = 0\n").is_err());
        assert!(Config::parse("[update]\nchannel = \"../x\"\n").is_err());
        assert!(Config::parse("[update]\ndev_release_keys = [\"nope\"]\n").is_err());
        // Debug test builds honour dev settings; release builds refuse them.
        assert_eq!(Config::parse("[update]\ndev_allow_unsigned = true\n").is_ok(), DEV_UPDATES);
    }

    #[test]
    fn an_invalid_file_gives_defaults_and_the_reason() {
        let path = std::env::temp_dir().join(format!("khandaq-config-{}.toml", std::process::id()));
        std::fs::write(&path, "[webhok]\nurl = 1\n").unwrap();
        let (config, problem) = Config::load_checked(&path);
        assert_eq!(config, Config::default());
        assert!(problem.unwrap().contains("webhok"));
        std::fs::write(&path, "").unwrap();
        assert_eq!(Config::load_checked(&path).1, None);
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn webhook_needs_https_unless_allowed() {
        assert!(Config::parse("[webhook]\nurl = \"http://siem.local/hook\"\n").unwrap_err().contains("allow_http"));
        let c = Config::parse("[webhook]\nurl = \"http://siem.local/hook\"\nallow_http = true\nsecret = \"0123456789abcdef\"\n").unwrap();
        assert!(c.webhook.unwrap().allow_http);
        assert!(Config::parse("[webhook]\nurl = \"https://x\"\nsecret = \"short\"\n").is_err());
    }

    #[test]
    fn syslog_and_event_log_sections() {
        let c = Config::parse("[syslog]\nserver = \"siem.example\"\ntransport = \"tls\"\n[event_log]\nenabled = false\n").unwrap();
        let s = c.syslog.unwrap();
        assert_eq!((s.transport, s.facility), (SyslogTransport::Tls, 13));
        assert!(!c.event_log.enabled);
        assert!(Config::default().event_log.enabled, "on by default");
        assert!(Config::parse("[syslog]\nserver = \"\"\n").is_err());
        assert!(Config::parse("[syslog]\nserver = \"h:99999\"\n").is_err());
        assert!(Config::parse("[syslog]\nserver = \"h\"\nfacility = 40\n").is_err());
        assert!(Config::parse("[syslog]\nserver = \"h\"\ntransport = \"carrier-pigeon\"\n").is_err());
    }

    /// Precedence: policy > agent.toml > defaults, key by key.
    #[test]
    fn policy_wins_over_the_file_key_by_key() {
        use khandaq_core::managed::ManagedPolicy;
        let mut c = Config::parse(
            "[webhook]\nurl = \"https://file.example/hook\"\nauthorization = \"Bearer file\"\n[retention]\nhistory_days = 30\nlog_days = 7\n[network]\nproxy = \"http://file-proxy:3128\"\n",
        )
        .unwrap();
        let p = ManagedPolicy::from_tree(&serde_json::json!({
            "webhook": {"url": "https://gpo.example/hook", "secret": "0123456789abcdef0123"},
            "retention": {"history_days": 180},
            "network": {"proxy": "http://gpo-proxy:8080"},
            "syslog": {"server": "siem.corp:6514", "transport": "TLS"},
            "event_log": {"enabled": 0}
        }));
        assert!(c.apply_policy(&p).is_empty());
        let w = c.webhook.as_ref().unwrap();
        assert_eq!(w.url, "https://gpo.example/hook", "policy wins");
        assert_eq!(w.authorization.as_deref(), Some("Bearer file"), "unmanaged keys keep the file's value");
        assert_eq!(w.secret.as_deref(), Some("0123456789abcdef0123"));
        assert_eq!((c.retention.history_days, c.retention.log_days, c.retention.event_days), (180, 7, 30));
        assert_eq!(c.network.proxy.as_deref(), Some("http://gpo-proxy:8080"));
        assert_eq!(c.syslog.as_ref().unwrap().transport, SyslogTransport::Tls);
        assert!(!c.event_log.enabled);

        // A managed value that would be invalid is dropped; the file's stays.
        let bad = ManagedPolicy::from_tree(&serde_json::json!({
            "webhook": {"url": "http://plain.example/hook"},
            "retention": {"history_days": 0},
            "syslog": {"transport": "pigeon"}
        }));
        let problems = c.apply_policy(&bad);
        assert_eq!(problems.len(), 3, "{problems:?}");
        assert_eq!(c.webhook.as_ref().unwrap().url, "https://gpo.example/hook");
        assert_eq!(c.retention.history_days, 180);

        // Policy alone can turn an output on.
        let mut empty = Config::default();
        let on = ManagedPolicy::from_tree(&serde_json::json!({"webhook": {"url": "https://only.example"}}));
        assert!(empty.apply_policy(&on).is_empty());
        assert_eq!(empty.webhook.unwrap().timeout(), Duration::from_secs(10));
    }

    #[test]
    fn bad_values_are_rejected() {
        assert!(Config::parse("[webhook]\nurl = \"ftp://x\"\n").is_err());
        assert!(Config::parse("[webhook]\nurl = \"https://x\"\nretries = 3\n").is_err());
        assert!(Config::parse("[webhook]\nurl = \"http://x\"\n").is_err(), "https unless allow_http");
        assert!(Config::parse("[webhok]\nurl = \"https://x\"\n").is_err());
    }
}

/// The config file as this process loaded it (once, at start).
#[derive(Debug, Clone)]
pub struct Loaded {
    pub path: PathBuf,
    pub config: Config,
    /// Why the file was not used, for the `agent.config.invalid` finding.
    pub problem: Option<String>,
}

impl Loaded {
    pub fn load(path: &Path) -> Self {
        let (config, problem) = Config::load_checked(path);
        Self { path: path.to_path_buf(), config, problem }
    }
}

/// `agent.config.invalid`: fails while `agent.toml` cannot be used, so an
/// administrator learns that the agent runs on defaults (no webhook, no
/// proxy, no licence key from the file) instead of finding out much later.
pub struct ConfigCheck {
    meta: khandaq_core::CheckMeta,
    path: PathBuf,
    problem: Option<String>,
}

pub const CONFIG_CHECK_ID: &str = "agent.config.invalid";

impl ConfigCheck {
    pub fn new(loaded: &Loaded) -> Self {
        Self {
            meta: khandaq_core::CheckMeta {
                id: CONFIG_CHECK_ID,
                title: "Agent configuration file",
                domain: khandaq_core::Domain::Os,
                targets: khandaq_core::Targets::EVERYWHERE,
                severity: khandaq_core::Severity::Medium,
                description: "agent.toml can be read and every setting in it is valid. While it is not, the agent runs on its defaults.",
                requires_admin: false,
                interval: Duration::from_secs(6 * 60 * 60),
            },
            path: loaded.path.clone(),
            problem: loaded.problem.clone(),
        }
    }
}

impl khandaq_core::Check for ConfigCheck {
    fn meta(&self) -> &khandaq_core::CheckMeta {
        &self.meta
    }

    fn run(&self, _: &khandaq_core::CheckContext) -> Result<Vec<khandaq_core::Finding>, khandaq_core::CheckError> {
        let path = self.path.display().to_string();
        Ok(vec![match &self.problem {
            None => self.meta.pass("The agent configuration is valid (or absent: defaults)").evidence("path", path),
            Some(problem) => self
                .meta
                .fail("The agent configuration file is invalid; the agent runs on its defaults")
                .evidence("path", path)
                .evidence("problem", problem.clone())
                .remediation(format!("Fix {} and restart the Al-Khandaq service", self.path.display())),
        }])
    }
}
