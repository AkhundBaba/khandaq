//! `av.behaviour`: the user-mode behaviour layer ("EDR-lite").
//!
//! Static scanning misses what only shows when a program runs: ransomware
//! encrypting documents, Office starting a shell, a living-off-the-land
//! binary downloading a payload, a process talking to a known botnet server.
//! This module watches for those, in user mode, without a kernel driver:
//!
//! ```text
//!  sources (per OS)            engine (this file)                     response
//!  ───────────────────         ─────────────────────────────          ─────────────────────────
//!  Windows: ETW Kernel-     ┐  ProcessTable (parent, image, cmd)  ┐   suspend tree now (monitor)
//!   Process/File, DNS,      │  Sigma rules (sigma.rs, ruleset.rs) │   kill + quarantine image
//!   Kernel-Network; Sysmon  ├─►Ransomware tracker (ransom.rs)     ├──► (av-response policy,
//!  Linux: proc connector,   │  Canaries (canary.rs)               │    `av.behaviour.contain`)
//!   fanotify / inotify      │  C2 addresses (Feodo, content)      │   memory scan (memscan.rs)
//!  macOS: polling, FSEvents ┘  Memory-scan queue                  ┘   notification, Event Log, audit
//! ```
//!
//! **Detect vs prevent.** Everything here reacts after the fact: a process
//! has already started, a file has already been written. Suspension stops
//! ransomware within a second or two of the verdict (a few files lost, not a
//! disk). Blocking before execution remains Microsoft Defender's job on
//! Windows (it stays the active antivirus) and `av.realtime.exec` on Linux.
//!
//! **False-positive guards.** Signed backup and sync tools are allowed
//! ([`allowed`]), canaries are hidden and kept out of cloud sync, Explorer
//! deleting a canary only recreates it, and a learning period (default three
//! days) makes heuristic verdicts alert-only while it runs. Canary hits and
//! recovery tampering (shadow copy deletion) act from day one. A signed
//! program flagged only for how its files look is frozen and a person decides
//! ([`ask`]).
//!
//! **AI agents.** Every event is tagged with the nearest AI agent in its
//! process ancestry (`AgentName`, `AgentProcessId`; the agent list is
//! `khandaq-ai`'s catalogue, handed in by the service through
//! [`set_agent_matcher`]). Rules tagged `khandaq.ai-agent`
//! (`rules/sigma/khandaq/khandaq-ai-agents.yml`) test that field; when one
//! matches, other rules' hits of the same or a lower level on the same event
//! are dropped as duplicates (recovery rules stay). Any other rule hit under
//! an agent is raised one level and names the agent. Agents are never
//! blocked outright: a raised level never stops anything, and no rule ever
//! suspends the agent process itself (only a process it started, when
//! `stop_on_rules` asks for that; the ransomware verdicts are not rules and
//! still contain whoever encrypts). Reads of the opt-in decoy credentials
//! ([`canary::Decoy`]) are reported, never stopped: High when an AI agent is
//! above the reader or it is unsigned, Medium for another signed program,
//! and not at all for Al-Khandaq's own programs.

pub mod ask;
pub mod canary;
pub mod contain;
pub mod event;
pub mod memscan;
pub mod ransom;
pub mod respond;
pub mod ruleset;
pub mod sigma;
pub mod simulate;
pub mod sources;
pub mod store;

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use khandaq_core::{CheckContext, CheckError, Domain, EventSink, Finding, Monitor, MonitorMeta, Severity, Status, StopToken, Targets};
use khandaq_time::UtcTimestamp;

use crate::config::{self, AvConfig};
use event::{Category, Event, ProcessInfo, ProcessTable};
use ransom::{FileOp, Tracker, Verdict};
use ruleset::RuleSet;
use sigma::{Level, Rule};
use store::{Detection, Kind, ProcNode, State};

pub const MONITOR_ID: &str = "av.behaviour";

/// Names the AI agent a process is, from its image and command line.
pub type AgentMatcher = std::sync::Arc<dyn Fn(&str, &str) -> Option<String> + Send + Sync>;

static AGENTS: std::sync::OnceLock<AgentMatcher> = std::sync::OnceLock::new();

/// Set once by the service: how to recognise an AI agent process.
pub fn set_agent_matcher(m: AgentMatcher) {
    let _ = AGENTS.set(m);
}

/// The tag of rules written for processes under an AI agent.
const AGENT_TAG: &str = "khandaq.ai-agent";

fn is_agent_rule(r: &Rule) -> bool {
    r.tags.iter().any(|t| t.eq_ignore_ascii_case(AGENT_TAG))
}

/// Events waiting for the engine; beyond this they are dropped (and counted).
pub const QUEUE: usize = 32_768;

/// Backup and sync programs the ransomware heuristics leave alone: (file
/// name, publisher the signature must name). Without a matching signature
/// (Windows) they get no pass. On Linux and macOS there is no signature to
/// check, so the name alone counts for the tools listed with `None`.
const ALLOWED_TOOLS: &[(&str, Option<&str>)] = &[
    ("onedrive.exe", Some("Microsoft")),
    ("filecoauth.exe", Some("Microsoft")),
    ("dropbox.exe", Some("Dropbox")),
    ("googledrivefs.exe", Some("Google")),
    ("googledrivesync.exe", Some("Google")),
    ("icloudservices.exe", Some("Apple")),
    ("iclouddrive.exe", Some("Apple")),
    ("bztransmit.exe", Some("Backblaze")),
    ("bzbui.exe", Some("Backblaze")),
    ("veeam.endpoint.service.exe", Some("Veeam")),
    ("veeamagent.exe", Some("Veeam")),
    ("trueimagehomeservice.exe", Some("Acronis")),
    ("reflectbin.exe", Some("Macrium")),
    ("carbonitebackup.exe", Some("Carbonite")),
    ("wbengine.exe", Some("Microsoft")),
    ("sdclt.exe", Some("Microsoft")),
    ("msmpeng.exe", Some("Microsoft")),
    ("searchprotocolhost.exe", Some("Microsoft")),
    ("restic", None),
    ("borg", None),
    ("kopia", None),
    ("rclone", None),
    ("duplicity", None),
    ("timeshift", None),
    ("deja-dup", None),
    ("backupd", None),
    ("bird", None),
];

/// Whether the program at `image` matches a rule at Suspicious or above.
/// Learning mode gives such a program no benefit of the doubt.
pub(crate) fn image_matches_rule(image: &str) -> bool {
    let Ok(engine) = crate::engine::shared() else { return false };
    match engine.scanner(crate::engine::ScanOptions::default()).scan_path(Path::new(image)) {
        crate::engine::FileOutcome::Scanned(r) => r.detections.iter().any(|d| d.info.confidence >= crate::rules::Confidence::Suspicious),
        crate::engine::FileOutcome::Skipped { .. } => false,
    }
}

/// Side effects the engine needs, so it can be tested with a script.
pub trait Effects {
    /// Freezes `root` and its descendants; returns the pids frozen.
    fn suspend(&mut self, root: u32) -> Vec<u32>;
    /// (encrypted, simulated) for the first bytes of `path`.
    fn sample(&mut self, path: &Path) -> Option<(bool, bool)>;
    /// The signer's subject of a program, if signed.
    fn signer(&mut self, image: &str) -> Option<String>;
    /// Writes a canary back after Explorer removed it.
    fn replant(&mut self, path: &Path);
    /// Whether the program's file matches a detection rule (Suspicious or worse).
    fn matches_rule(&mut self, _image: &str) -> bool {
        false
    }
    /// Whether a user exclusion (path or SHA-256, from the scanner settings) covers the program.
    fn excluded(&mut self, _image: &str) -> bool {
        false
    }
    /// Whether `path` is a folder now.
    fn is_folder(&mut self, _path: &Path) -> bool {
        false
    }
    /// Whether the program is one of Al-Khandaq's own installed programs (its hash list).
    fn own_program(&mut self, _image: &str) -> bool {
        false
    }
    /// [`Effects::signer`], read from the file now.
    fn signer_now(&mut self, image: &str) -> Option<String> {
        self.signer(image)
    }
    /// The name the publisher gave the program, if its file says one.
    fn original_name(&mut self, _image: &str) -> Option<String> {
        None
    }
    /// When a process started; `None` when it is gone.
    fn started(&mut self, _pid: u32) -> Option<u64> {
        Some(1)
    }
    /// What a person was asked (`Held`) or allowed (`Released`) about this run of `root`.
    fn answer(&mut self, _root: u32) -> Option<State> {
        None
    }
}

/// The real side effects.
pub struct System;

impl Effects for System {
    fn suspend(&mut self, root: u32) -> Vec<u32> {
        contain::suspend_tree(root).into_iter().filter(|t| t.ok).map(|t| t.pid).collect()
    }

    fn sample(&mut self, path: &Path) -> Option<(bool, bool)> {
        ransom::sample_file(path).ok()
    }

    fn signer(&mut self, image: &str) -> Option<String> {
        crate::trust::signer(Path::new(image)).map(|s| s.subject)
    }

    fn replant(&mut self, path: &Path) {
        // Under Controlled folder access the minute check puts it back, minding what was refused.
        if let Some(folder) = path.parent()
            && crate::folder_access::settings().is_none()
        {
            canary::plant(&[folder.to_path_buf()]);
        }
    }

    fn matches_rule(&mut self, image: &str) -> bool {
        image_matches_rule(image)
    }

    fn excluded(&mut self, image: &str) -> bool {
        excluded_by_settings(image)
    }

    fn is_folder(&mut self, path: &Path) -> bool {
        khandaq_core::safe::userfile::kind(path) == Some(khandaq_core::safe::userfile::Kind::Dir)
    }

    fn own_program(&mut self, image: &str) -> bool {
        own_program(image)
    }

    fn signer_now(&mut self, image: &str) -> Option<String> {
        crate::trust::signer_now(Path::new(image)).map(|s| s.subject)
    }

    fn original_name(&mut self, image: &str) -> Option<String> {
        crate::trust::original_name(Path::new(image))
    }

    fn started(&mut self, pid: u32) -> Option<u64> {
        crate::procs::started(pid)
    }

    fn answer(&mut self, root: u32) -> Option<State> {
        ask::answer(root)
    }
}

/// Whether `image` is one of Al-Khandaq's own installed programs, by its hash.
pub(crate) fn own_program(image: &str) -> bool {
    // The answer per program, kept while its size and time are the same: the scan worker is not hashed at every read.
    type Own = HashMap<String, (u64, Option<std::time::SystemTime>, bool)>;
    static SEEN: std::sync::Mutex<Option<Own>> = std::sync::Mutex::new(None);
    let Ok(m) = std::fs::metadata(image) else { return false };
    let stamp = (m.len(), m.modified().ok());
    let mut seen = SEEN.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let seen = seen.get_or_insert_with(HashMap::new);
    if let Some(&(len, at, own)) = seen.get(image)
        && (len, at) == stamp
    {
        return own;
    }
    let own = crate::quarantine::fingerprint(Path::new(image)).is_ok_and(|(sha, _)| crate::trust::is_own_binary(&sha));
    if seen.len() > 1_000 {
        seen.clear();
    }
    seen.insert(image.to_string(), (stamp.0, stamp.1, own));
    own
}

/// Whether the scanner's path or hash exclusions cover `image`.
pub(crate) fn excluded_by_settings(image: &str) -> bool {
    let ex = config::AvConfig::load().exclusion_set();
    let p = Path::new(image);
    !image.is_empty() && (ex.path(p) || (!ex.hashes.is_empty() && crate::quarantine::fingerprint(p).is_ok_and(|(sha, _)| ex.hash(&sha))))
}

/// Whether `image` is on the behaviour allowlist (full path or bare file name).
pub fn on_allow_list(image: &str, allow_list: &[String]) -> bool {
    let name = event::file_name(image).unwrap_or_default().to_ascii_lowercase();
    let norm = |s: &str| s.replace('/', "\\").to_ascii_lowercase();
    !image.is_empty() && allow_list.iter().any(|a| norm(a) == norm(image) || (!a.contains(['\\', '/']) && a.eq_ignore_ascii_case(&name)))
}

/// Whether the user told Al-Khandaq to leave `image` alone: the behaviour
/// allowlist or a scanner exclusion.
pub fn user_excepted(image: &str, allow_list: &[String], fx: &mut dyn Effects) -> bool {
    on_allow_list(image, allow_list) || (!image.is_empty() && fx.excluded(image))
}

/// Whether the ransomware heuristics should leave `image` alone.
pub fn allowed(image: &str, allow_list: &[String], fx: &mut dyn Effects) -> bool {
    if user_excepted(image, allow_list, fx) {
        return true;
    }
    let name = event::file_name(image).unwrap_or_default().to_ascii_lowercase();
    match ALLOWED_TOOLS.iter().find(|(n, _)| *n == name) {
        Some((_, None)) => !cfg!(windows),
        Some((_, Some(publisher))) => fx.signer(image).is_some_and(|s| s.to_ascii_lowercase().contains(&publisher.to_ascii_lowercase())),
        None => false,
    }
}

/// Rules about deleting backups and recovery: tagged T1490 (Inhibit System Recovery).
fn is_recovery_rule(r: &Rule) -> bool {
    r.tags.iter().any(|t| t.eq_ignore_ascii_case("attack.t1490"))
}

/// Processes whose tree must not be the containment root: the shell and
/// service hosts. Containing a detection under one of them stops the
/// detected process itself, not its parent.
fn is_host(image: &str) -> bool {
    let name = event::file_name(image).unwrap_or_default().to_ascii_lowercase();
    canary::is_shell(image)
        || [
            "services.exe",
            "svchost.exe",
            "wininit.exe",
            "winlogon.exe",
            "userinit.exe",
            "runtimebroker.exe",
            "taskhostw.exe",
            "taskeng.exe",
            "systemd",
            "init",
            "launchd",
            "sshd",
            "gnome-shell",
            "plasmashell",
            "loginwindow",
        ]
        .contains(&name.as_str())
}

/// What the engine produced from one event or tick.
#[derive(Debug, Default)]
pub struct Output {
    pub detections: Vec<Detection>,
    /// Programs to scan in memory (pid, why).
    pub memory_scans: Vec<(u32, String)>,
}

/// The engine: state carried between events.
pub struct Engine {
    pub cfg: config::Behaviour,
    pub rules: RuleSet,
    pub procs: ProcessTable,
    pub tracker: Tracker,
    c2: HashMap<IpAddr, crate::ioc::C2Ip>,
    /// (due, pid, path) files to sample once their writer has paused.
    samples: VecDeque<(Instant, u32, PathBuf)>,
    /// (pid, rule id) already reported, with when.
    seen: HashMap<(u32, String), Instant>,
    /// Destination addresses already reported.
    seen_net: HashSet<(u32, IpAddr)>,
    own_pid: u32,
    pub events: u64,
    /// Extra containment roots learned: none yet; reserved for richer allowlists.
    pub learned: Vec<String>,
    /// Programs (lowercase) that a High or Critical behaviour rule has flagged.
    rule_flagged: HashSet<String>,
    /// Recognises AI agent processes; none: no agent tagging.
    pub agents: Option<AgentMatcher>,
    /// pid -> (agent pid, name) found in its ancestry.
    agent_cache: HashMap<u32, Option<(u32, String)>>,
    /// Decoy credential files, lowercase.
    pub decoys: Vec<String>,
    /// Processes frozen for a person to decide: pid -> (top process, since).
    frozen: HashMap<u32, (u32, Instant)>,
}

const SAMPLE_DELAY: Duration = Duration::from_millis(300);
/// Events of a frozen process that come this long after the freeze were not made before it.
const LATE_EVENTS: Duration = Duration::from_secs(5);
const SAMPLES_PER_TICK: usize = 32;
const MAX_PENDING_SAMPLES: usize = 2048;

impl Engine {
    pub fn new(cfg: config::Behaviour, rules: RuleSet) -> Self {
        Self {
            cfg,
            rules,
            procs: ProcessTable::default(),
            tracker: Tracker::new(ransom::Thresholds::default()),
            c2: HashMap::new(),
            samples: VecDeque::new(),
            seen: HashMap::new(),
            seen_net: HashSet::new(),
            own_pid: std::process::id(),
            events: 0,
            learned: Vec::new(),
            rule_flagged: HashSet::new(),
            agents: AGENTS.get().cloned(),
            agent_cache: HashMap::new(),
            decoys: Vec::new(),
            frozen: HashMap::new(),
        }
    }

    /// The AI agent in `pid`'s ancestry (cached per pid).
    fn agent_of(&mut self, pid: u32) -> Option<(u32, String)> {
        let m = self.agents.clone()?;
        if let Some(c) = self.agent_cache.get(&pid) {
            return c.clone();
        }
        let found = self.procs.agent(pid, &*m);
        if self.agent_cache.len() >= 20_000 {
            self.agent_cache.clear();
        }
        self.agent_cache.insert(pid, found.clone());
        found
    }

    pub fn set_c2(&mut self, list: &[crate::ioc::C2Ip]) {
        self.c2 = list.iter().filter_map(|c| c.ip.parse().ok().map(|ip| (ip, c.clone()))).collect();
    }

    pub fn set_own_pid(&mut self, pid: u32) {
        self.own_pid = pid;
    }

    fn learning(&self) -> bool {
        self.cfg.learning(UtcTimestamp::now())
    }

    /// One event in; detections out. Side effects go through `fx`.
    pub fn handle(&mut self, mut e: Event, fx: &mut dyn Effects, out: &mut Output) {
        self.events += 1;
        if e.pid == self.own_pid {
            return;
        }
        match e.category {
            Category::ProcessCreation => {
                let info = ProcessInfo {
                    pid: e.pid,
                    parent: e.get("ParentProcessId").and_then(|p| p.parse().ok()),
                    image: e.get("Image").unwrap_or_default().to_string(),
                    cmdline: e.get("CommandLine").unwrap_or_default().to_string(),
                    user: e.get("User").unwrap_or_default().to_string(),
                    started: Some(e.at),
                };
                if info.parent == Some(self.own_pid) && info.image.to_ascii_lowercase().contains("khandaq-scan-worker") {
                    // Our own scan workers.
                    return;
                }
                // A new process: what an earlier one with this pid did is not its doing.
                // Two sources may report the same start.
                let again = self.procs.get(e.pid).is_some_and(|p| p.started.is_some_and(|t| (e.at - t).num_seconds().abs() < 10));
                if !again {
                    self.tracker.forget(e.pid);
                    self.frozen.remove(&e.pid);
                }
                self.procs.started(info);
                self.agent_cache.remove(&e.pid);
                self.procs.enrich(&mut e);
            }
            Category::ProcessTermination => {
                self.procs.exited(e.pid);
                self.agent_cache.remove(&e.pid);
                return;
            }
            _ => self.procs.enrich(&mut e),
        }
        if let Some((pid, name)) = self.agent_of(e.pid) {
            e.set("AgentName", name);
            e.set("AgentProcessId", pid.to_string());
        }
        match e.category {
            Category::FileEvent | Category::FileRename | Category::FileDelete => self.on_file(&e, fx, out),
            Category::NetworkConnection | Category::DnsQuery => self.on_network(&e, out),
            // A decoy read is its own alert; the credential rules would only repeat it.
            Category::FileAccess if self.on_access(&e, fx, out) => return,
            // Walking past a folder (`find`, `dir`) reads no key in it; opening a file there still counts.
            Category::FileAccess if e.target().is_some_and(|p| fx.is_folder(&p)) => return,
            _ => {}
        }
        self.on_rules(&e, fx, out);
    }

    fn on_rules(&mut self, e: &Event, fx: &mut dyn Effects, out: &mut Output) {
        let mut hits: Vec<Rule> = self.rules.matches(e).cloned().collect();
        if let Some(top) = hits.iter().filter(|r| is_agent_rule(r)).map(|r| r.level).max() {
            // The agent rule says the same thing, with the agent: one alert, not two. Recovery
            // rules (which may stop) and anything more serious stay.
            hits.retain(|r| is_agent_rule(r) || is_recovery_rule(r) || r.level > top);
        }
        let agent = e.get("AgentName").map(str::to_string);
        let agent_pid: Option<u32> = e.get("AgentProcessId").and_then(|p| p.parse().ok());
        for rule in hits {
            let key = (e.pid, if rule.id.is_empty() { rule.title.clone() } else { rule.id.clone() });
            if self.seen.get(&key).is_some_and(|t| t.elapsed() < Duration::from_secs(600)) {
                continue;
            }
            if self.seen.len() > 10_000 {
                self.seen.retain(|_, t| t.elapsed() < Duration::from_secs(600));
            }
            self.seen.insert(key, Instant::now());
            let recovery = is_recovery_rule(&rule);
            let kind = if recovery { Kind::Recovery } else { Kind::Rule };
            // Under an agent a general rule is raised one level, for the report only.
            let level = if agent.is_some() && !is_agent_rule(&rule) { rule.level.raised() } else { rule.level };
            let mut d = self.detection(e.pid, kind, &rule.title, level.as_str(), &format!("matched the rule \"{}\"", rule.title));
            d.summary_key =
                Some(khandaq_core::Message { key: "bh.sum.rule".into(), args: [("rule".to_string(), rule.title.clone())].into() });
            if let Some(a) = &agent {
                d.summary = format!("matched the rule \"{}\" under the AI agent {a}", rule.title);
                d.summary_key = Some(khandaq_core::Message {
                    key: "bh.sum.rule_agent".into(),
                    args: [("rule".to_string(), rule.title.clone()), ("agent".to_string(), a.clone())].into(),
                });
                add_agent(&mut d, a, agent_pid);
            }
            d.rule_id = rule.id.clone();
            d.rule_author = rule.author.clone();
            d.rule_license = rule.license.clone();
            d.rule_source = rule.source.clone();
            d.attack = rule.attack_ids();
            for f in rule.fields() {
                if let Some(v) = e.get(f) {
                    d.evidence.insert(f.to_string(), v.chars().take(512).collect());
                }
            }
            d.evidence.insert("source".into(), e.source.as_str().into());
            let serious = rule.level >= Level::High;
            if serious && !d.image.is_empty() {
                if self.rule_flagged.len() >= 4096 {
                    self.rule_flagged.clear();
                }
                self.rule_flagged.insert(d.image.to_ascii_lowercase());
            }
            // Recovery tampering acts from day one; other rules only when settings ask.
            let stop = if recovery { self.cfg.stop_ransomware } else { serious && self.cfg.stop_on_rules && !self.learning() };
            // The agent itself is never stopped: developers would remove Al-Khandaq.
            let stop = stop && agent_pid != Some(e.pid);
            if stop && user_excepted(&d.image, &self.cfg.allow_programs, fx) {
                d.state = State::Allowed;
            } else if stop {
                let root = self.containment_root(e.pid);
                let root = if agent_pid == Some(root) { e.pid } else { root };
                d.suspended = fx.suspend(root);
                d.state = if d.suspended.is_empty() { State::Failed } else { State::Suspended };
                d.evidence.insert("containment_root".into(), root.to_string());
            } else if recovery || serious || level >= Level::High {
                d.state = if self.learning() && !recovery { State::Learning } else { State::Alerted };
            }
            if serious && self.cfg.memory_scan {
                out.memory_scans.push((e.pid, rule.title.clone()));
            }
            out.detections.push(d);
        }
    }

    /// For recovery tampering, the program that ran `vssadmin`: its parent,
    /// unless that is the shell or a service host.
    fn containment_root(&self, pid: u32) -> u32 {
        match self.procs.get(pid).and_then(|p| p.parent).and_then(|pp| self.procs.get(pp)) {
            Some(parent) if !is_host(&parent.image) && parent.pid != self.own_pid && parent.pid > 4 => parent.pid,
            _ => pid,
        }
    }

    fn on_file(&mut self, e: &Event, fx: &mut dyn Effects, out: &mut Output) {
        let Some(target) = e.target() else { return };
        self.refreeze(e.pid, fx);
        let now = Instant::now();
        let op = match e.category {
            Category::FileRename => match e.get("SourceFilename") {
                Some(from) => FileOp::Rename { from: PathBuf::from(from) },
                None => FileOp::Write,
            },
            Category::FileDelete => FileOp::Delete,
            _ if e.get("EventType").is_some_and(|t| t == "create") => FileOp::Create,
            _ => FileOp::Write,
        };
        let image = e.image().unwrap_or_default().to_string();
        let touches_canary = self.tracker.is_canary(&target) || matches!(&op, FileOp::Rename { from } if self.tracker.is_canary(from));
        if touches_canary && canary::is_shell(&image) {
            // A person deleting or moving it: put it back, no alarm.
            if matches!(op, FileOp::Delete | FileOp::Rename { .. }) {
                let path = match &op {
                    FileOp::Rename { from } => from.clone(),
                    _ => target.clone(),
                };
                fx.replant(&path);
            }
            return;
        }
        let (verdict, want_sample) = self.tracker.on_file(e.pid, op, &target, now);
        if want_sample && self.samples.len() < MAX_PENDING_SAMPLES {
            self.samples.push_back((now + SAMPLE_DELAY, e.pid, target));
        }
        if let Some(v) = verdict {
            self.on_verdict(e.pid, v, fx, out);
        }
    }

    /// A watched file was opened: report it if it is a decoy credential
    /// file. Returns whether it was one.
    fn on_access(&mut self, e: &Event, fx: &mut dyn Effects, out: &mut Output) -> bool {
        let Some(target) = e.get("TargetFilename") else { return false };
        let lower = target.to_lowercase();
        if !self.decoys.contains(&lower) {
            return false;
        }
        let image = e.image().unwrap_or_default().to_string();
        if canary::is_shell(&image) || canary::indexes_files(&image) || allowed(&image, &self.cfg.allow_programs, fx) {
            return true;
        }
        let key = (e.pid, format!("decoy:{lower}"));
        if self.seen.get(&key).is_some_and(|t| t.elapsed() < Duration::from_secs(600)) {
            return true;
        }
        // Our own scan worker walks the homes; signed (or listed) by us, it is no scraper.
        let signer = fx.signer(&image);
        if signer.as_deref().is_some_and(|s| s.eq_ignore_ascii_case(crate::trust::OWN_PUBLISHER)) || fx.own_program(&image) {
            return true;
        }
        self.seen.insert(key, Instant::now());
        // A signed reader with no AI agent above it is likely another security, backup or indexing tool.
        // Linux signs nothing, so there only an agent above the reader makes it High (not rsync or tar).
        let unsigned = signer.is_none() && !cfg!(target_os = "linux");
        let level = if e.get("AgentName").is_some() || unsigned { "high" } else { "medium" };
        let mut d =
            self.detection(e.pid, Kind::Decoy, "Decoy credential file read", level, &format!("read the decoy credential file {target}"));
        d.summary_key = Some(khandaq_core::Message { key: "bh.sum.decoy".into(), args: [("file".to_string(), target.to_string())].into() });
        d.rule_author = "Al-Khandaq".into();
        d.rule_license = "GPL-3.0-only".into();
        d.rule_source = "decoy".into();
        d.attack = vec!["T1552.001".into()];
        d.evidence.insert("decoy".into(), target.to_string());
        d.evidence.insert("source".into(), e.source.as_str().into());
        if let Some(a) = e.get("AgentName") {
            add_agent(&mut d, a, e.get("AgentProcessId").and_then(|p| p.parse().ok()));
        }
        // Reported, never stopped: a scraper has the fake key already, and the reader may be a person's own tool.
        d.state = State::Alerted;
        out.detections.push(d);
        true
    }

    /// Samples files whose delay has passed. Call often (every ~100 ms).
    pub fn tick(&mut self, fx: &mut dyn Effects, out: &mut Output) {
        let now = Instant::now();
        let mut done = 0;
        while done < SAMPLES_PER_TICK && self.samples.front().is_some_and(|(due, _, _)| *due <= now) {
            let Some((_, pid, path)) = self.samples.pop_front() else { break };
            done += 1;
            if let Some((encrypted, simulated)) = fx.sample(&path)
                && let Some(v) = self.tracker.on_sample(pid, &path, encrypted, simulated, now)
            {
                self.on_verdict(pid, v, fx, out);
            }
        }
    }

    fn on_verdict(&mut self, pid: u32, v: Verdict, fx: &mut dyn Effects, out: &mut Output) {
        let image = self.procs.get(pid).map(|p| p.image.clone()).unwrap_or_default();
        // One question per program: what its processes did before they froze is no news.
        let root = self.program_root(pid, fx);
        let answer = if out.detections.iter().any(|d| d.state == State::Held && ask::root_of(d) == root) {
            Some(State::Held)
        } else {
            fx.answer(root)
        };
        let open = answer == Some(State::Held);
        if v.is_weak() && answer.is_some() {
            if open {
                for p in fx.suspend(root) {
                    self.frozen.insert(p, (root, Instant::now()));
                }
            }
            tracing::info!(pid, root, ?answer, "weak ransomware evidence again; a person was asked about this run already");
            return;
        }
        let (kind, title) = match &v {
            Verdict::Canary { .. } => (Kind::Canary, "Ransomware canary file changed"),
            Verdict::Encryption { .. } => (Kind::Ransomware, "Ransomware behaviour: files encrypted"),
        };
        let mut d = self.detection(pid, kind, title, "critical", &v.summary());
        d.summary_key = Some(v.summary_key());
        d.rule_author = "Al-Khandaq".into();
        d.rule_license = "GPL-3.0-only".into();
        d.rule_source = "heuristic".into();
        d.attack = vec!["T1486".into()];
        match &v {
            Verdict::Canary { path, op } => {
                d.evidence.insert("canary".into(), path.display().to_string());
                d.evidence.insert("operation".into(), op.clone());
            }
            Verdict::Encryption { files, encrypted, renames, new_extension, examples, simulated, .. } => {
                d.simulated = *simulated;
                d.evidence.insert("files_changed".into(), files.to_string());
                d.evidence.insert("files_encrypted".into(), encrypted.to_string());
                d.evidence.insert("renames".into(), renames.to_string());
                if let Some(x) = new_extension {
                    d.evidence.insert("new_extension".into(), x.clone());
                }
                d.evidence.insert("examples".into(), examples.iter().map(|p| p.display().to_string()).collect::<Vec<_>>().join("; "));
            }
        }
        let heuristic = matches!(v, Verdict::Encryption { .. });
        if !image.is_empty() && allowed(&image, &self.cfg.allow_programs, fx) {
            d.state = State::Allowed;
            d.level = "medium".into();
        } else if heuristic && self.learning() && !self.rule_flagged.contains(&image.to_ascii_lowercase()) && !fx.matches_rule(&image) {
            d.state = State::Learning;
        } else if self.cfg.stop_ransomware {
            let signer = if v.is_weak() { self.ask_first(pid, &image, fx) } else { None };
            self.stop_or_ask(&mut d, root, open, signer, fx);
        } else {
            d.state = State::Alerted;
        }
        if self.cfg.memory_scan && d.state != State::Allowed {
            out.memory_scans.push((pid, title.into()));
        }
        out.detections.push(d);
    }

    fn on_network(&mut self, e: &Event, out: &mut Output) {
        if !self.cfg.network_iocs || self.c2.is_empty() {
            return;
        }
        let mut ips: Vec<IpAddr> = Vec::new();
        if let Some(ip) = e.get("DestinationIp").and_then(|s| s.trim().parse().ok()) {
            ips.push(ip);
        }
        if let Some(results) = e.get("QueryResults") {
            // DNS-Client: "::ffff:192.0.2.7;type: 5 x.example;" and similar.
            for part in results.split([';', ' ', ',']) {
                let p = part.trim().trim_start_matches("::ffff:");
                if let Ok(ip) = p.parse() {
                    ips.push(ip);
                }
            }
        }
        for ip in ips {
            let Some(c2) = self.c2.get(&ip).cloned() else { continue };
            if !self.seen_net.insert((e.pid, ip)) {
                continue;
            }
            let what = match e.category {
                Category::DnsQuery => format!(
                    "resolved {} to {ip}, a {} command-and-control server (Feodo Tracker)",
                    e.get("QueryName").unwrap_or("a name"),
                    c2.malware
                ),
                _ => format!(
                    "connected to {ip}:{}, a {} command-and-control server (Feodo Tracker)",
                    e.get("DestinationPort").unwrap_or("?"),
                    c2.malware
                ),
            };
            let mut d = self.detection(e.pid, Kind::Network, "Connection to a known botnet server", "high", &what);
            d.rule_author = "abuse.ch Feodo Tracker".into();
            d.rule_license = "CC0-1.0".into();
            d.rule_source = "feodo".into();
            d.attack = vec!["T1071".into()];
            d.evidence.insert("ip".into(), ip.to_string());
            d.evidence.insert("malware".into(), c2.malware.clone());
            d.state = State::Alerted;
            if self.cfg.memory_scan {
                out.memory_scans.push((e.pid, "C2 connection".into()));
            }
            out.detections.push(d);
        }
    }

    /// The top process of the running program `pid` belongs to: a browser is
    /// many processes of one file, and half of it frozen helps nobody.
    fn program_root(&self, pid: u32, fx: &mut dyn Effects) -> u32 {
        let chain = self.procs.ancestry(pid);
        let Some(me) = chain.first().filter(|p| !p.image.is_empty()) else { return pid };
        let same = chain.iter().take_while(|p| p.image.eq_ignore_ascii_case(&me.image) && p.pid != self.own_pid);
        same.filter(|p| p.pid == pid || fx.started(p.pid).is_some()).last().map_or(pid, |p| p.pid)
    }

    /// The signer of a program that weak evidence may only freeze, not stop.
    /// Not for programs that run other people's code: their publisher signed
    /// none of it. Not for the shell, service hosts and Al-Khandaq's own
    /// window either: frozen for long they would lock the computer, or the
    /// very place to answer.
    fn ask_first(&self, pid: u32, image: &str, fx: &mut dyn Effects) -> Option<String> {
        if image.is_empty()
            || is_host(image)
            || self.rule_flagged.contains(&image.to_ascii_lowercase())
            || crate::procs::runs_others_code(image)
            || fx.original_name(image).is_some_and(|n| crate::procs::runs_others_code(&n))
        {
            return None;
        }
        let signer = fx.signer_now(image).filter(|s| !s.trim().is_empty())?;
        let named_ours = |p: &ProcessInfo| event::file_name(&p.image).is_some_and(|n| n.to_ascii_lowercase().starts_with("khandaq"));
        let ours = self.procs.ancestry(pid).iter().any(|p| named_ours(p) && fx.own_program(&p.image));
        (!ours && !fx.matches_rule(image)).then_some(signer)
    }

    /// Freezes: a `signer` means a person decides, else the automatic response
    /// stops it. `open`: a person was already asked about this program.
    fn stop_or_ask(&mut self, d: &mut Detection, root: u32, open: bool, signer: Option<String>, fx: &mut dyn Effects) {
        let Some(signer) = signer else {
            let target = if open { root } else { d.pid };
            d.suspended = fx.suspend(target);
            d.state = if d.suspended.is_empty() { State::Failed } else { State::Suspended };
            if open {
                d.evidence.insert(ask::ROOT.into(), root.to_string());
            }
            return;
        };
        let here = fx.started(d.pid).is_some();
        d.suspended = if here { fx.suspend(root) } else { Vec::new() };
        if here && !d.suspended.contains(&d.pid) {
            // It runs on and cannot be frozen, so there is no time to ask.
            d.state = if d.suspended.is_empty() { State::Failed } else { State::Suspended };
            return;
        }
        d.evidence.insert(ask::SIGNED_BY.into(), signer);
        d.evidence.insert(ask::ROOT.into(), root.to_string());
        d.started = d.suspended.iter().chain([&root]).filter_map(|p| Some((*p, fx.started(*p)?))).collect();
        if here {
            d.state = State::Held;
            self.watch_frozen(d);
        } else {
            d.state = State::Ended;
            d.level = "medium".into();
        }
    }

    /// Notices when something other than an answer resumes `d`'s processes.
    fn watch_frozen(&mut self, d: &Detection) {
        if d.state == State::Held {
            let root = ask::root_of(d);
            self.frozen.extend(d.suspended.iter().map(|p| (*p, (root, Instant::now()))));
        }
    }

    /// A frozen process changes files: whoever runs as the same user can
    /// resume it, but not answer for the person. Freezes it again.
    fn refreeze(&mut self, pid: u32, fx: &mut dyn Effects) {
        let Some(&(root, since)) = self.frozen.get(&pid) else { return };
        // Events from before the freeze arrive late.
        if since.elapsed() < LATE_EVENTS {
            return;
        }
        if fx.answer(root) == Some(State::Held) {
            tracing::warn!(pid, root, "a program frozen for a decision was resumed by something else; frozen again");
            for p in fx.suspend(root) {
                self.frozen.insert(p, (root, Instant::now()));
            }
        } else {
            self.frozen.retain(|_, (r, _)| *r != root);
        }
    }

    fn detection(&self, pid: u32, kind: Kind, title: &str, level: &str, summary: &str) -> Detection {
        let chain = self.procs.ancestry(pid);
        let me = chain.first();
        Detection {
            id: format!("{}-{pid}", UtcTimestamp::now().timestamp_millis()),
            at: UtcTimestamp::now(),
            kind,
            title: title.into(),
            level: level.into(),
            rule_id: String::new(),
            rule_author: String::new(),
            rule_license: String::new(),
            rule_source: String::new(),
            pid,
            image: me.map(|p| p.image.clone()).unwrap_or_default(),
            cmdline: me.map(|p| p.cmdline.chars().take(2048).collect()).unwrap_or_default(),
            tree: chain
                .iter()
                .rev()
                .map(|p| ProcNode { pid: p.pid, image: p.image.clone(), cmdline: p.cmdline.chars().take(512).collect() })
                .collect(),
            summary: summary.into(),
            summary_key: None,
            evidence: Default::default(),
            state: State::Alerted,
            suspended: Vec::new(),
            started: Default::default(),
            quarantined: None,
            simulated: me.is_some_and(|p| p.cmdline.contains("khandaq-simulation")),
            attack: Vec::new(),
        }
    }
}

fn add_agent(d: &mut Detection, agent: &str, pid: Option<u32>) {
    d.evidence.insert("agent".into(), agent.into());
    if let Some(p) = pid {
        d.evidence.insert("agent_pid".into(), p.to_string());
    }
}

/// The event a detection becomes, for history, notifications and SIEM.
pub fn finding(d: &Detection) -> Finding {
    let severity = match d.level.as_str() {
        "critical" => Severity::Critical,
        "high" => Severity::High,
        "medium" => Severity::Medium,
        "low" => Severity::Low,
        _ => Severity::Info,
    };
    let status = match (d.state, severity) {
        (State::Allowed, _) => Status::Pass,
        (_, Severity::Critical | Severity::High) => Status::Fail,
        (_, Severity::Medium) => Status::Warn,
        _ => Status::Pass,
    };
    let name = event::file_name(&d.image).unwrap_or("a program");
    let response = match d.state {
        State::Suspended => " It was frozen and will be stopped.",
        State::Ended => " It closed before it could be frozen.",
        State::Contained => " It was stopped.",
        State::Learning => " Learning mode: it was not stopped.",
        State::Failed => " It could not be stopped.",
        _ => "",
    };
    let pid = d.pid.to_string();
    let summary = if d.state == State::Held {
        format!("{name} (process {pid}) is frozen until you decide: it changed many files the way ransomware does")
    } else {
        format!("{name} (process {pid}) {}.{response}", d.summary)
    };
    let f = Finding::new(MONITOR_ID, Domain::Software, severity, status, summary);
    let f = if d.state == State::Held {
        f.key("sum.av.behaviour.held", &[("process", name), ("pid", &pid)])
            .remediation("Open it in Al-Khandaq and choose \"Let it continue\" or \"Stop it\". It stays frozen until then.")
    } else {
        f.key(
            "sum.av.behaviour.detected",
            &[("process", name), ("pid", &pid), ("title", &d.title), ("author", &d.rule_author), ("state", state_name(d.state))],
        )
    };
    let mut f = f
        .evidence("detection_id", &d.id)
        .evidence("kind", kind_name(d.kind))
        .evidence("title", &d.title)
        .evidence("rule", if d.rule_id.is_empty() { &d.title } else { &d.rule_id })
        .evidence("rule_author", &d.rule_author)
        .evidence("rule_license", &d.rule_license)
        .evidence("process", name)
        .evidence("pid", d.pid)
        .evidence("path", &d.image)
        .evidence("tree", d.tree_label())
        .evidence("response", state_name(d.state));
    if !d.attack.is_empty() {
        f = f.evidence("attack", d.attack.join(","));
    }
    if d.simulated {
        f = f.evidence("simulated", "true");
    }
    for (k, v) in &d.evidence {
        f = f.evidence(format!("ev.{k}"), v);
    }
    f
}

pub fn state_name(s: State) -> &'static str {
    match s {
        State::Alerted => "alerted",
        State::Learning => "learning",
        State::Suspended => "suspended",
        State::Held => "held",
        State::Ended => "ended",
        State::Contained => "contained",
        State::Released => "released",
        State::Failed => "failed",
        State::Allowed => "allowed",
    }
}

pub fn kind_name(k: Kind) -> &'static str {
    match k {
        Kind::Rule => "rule",
        Kind::Ransomware => "ransomware",
        Kind::Canary => "canary",
        Kind::Recovery => "recovery",
        Kind::Network => "network",
        Kind::Memory => "memory",
        Kind::Decoy => "decoy",
    }
}

// ---------------------------------------------------------------- monitor

pub struct BehaviourMonitor {
    meta: MonitorMeta,
}

impl BehaviourMonitor {
    pub fn new() -> Self {
        Self {
            meta: MonitorMeta {
                id: MONITOR_ID,
                title: "Behaviour protection",
                domain: Domain::Software,
                targets: Targets::EVERYWHERE,
                description: "Watches processes, file changes and network lookups for ransomware, living-off-the-land tools and known botnet servers, and stops ransomware.",
                requires_admin: true,
            },
        }
    }
}

impl Default for BehaviourMonitor {
    fn default() -> Self {
        Self::new()
    }
}

/// CPU time used by this process so far.
fn process_cpu() -> Option<Duration> {
    use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};
    let mut sys = System::new().ok()?;
    let me = Pid::from_u32(std::process::id());
    sys.refresh_processes_specifics(ProcessesToUpdate::Some(&[me]), false, ProcessRefreshKind::nothing().with_cpu());
    sys.process(me).map(|p| Duration::from_millis(p.accumulated_cpu_time()))
}

/// Starts behaviour protection's clock the first time it runs.
fn start_learning_clock() -> config::Behaviour {
    let mut local = AvConfig::load_local();
    if local.behaviour.learning_started.is_none() {
        local.behaviour.learning_started = Some(UtcTimestamp::now());
        if let Err(e) = local.save() {
            tracing::warn!(error = %e, "could not record when behaviour learning started");
        }
    }
    let mut cfg = AvConfig::load().behaviour;
    cfg.learning_started = local.behaviour.learning_started;
    cfg
}

impl Monitor for BehaviourMonitor {
    fn meta(&self) -> &MonitorMeta {
        &self.meta
    }

    fn run(&self, _ctx: &CheckContext, sink: &dyn EventSink, stop: &StopToken) -> Result<(), CheckError> {
        ask::settle();
        // Turned off: idle, re-reading the settings every minute.
        let mut removed_under = None;
        while !AvConfig::load().behaviour.enabled {
            // What Windows refused is kept, so turning protection back on does not try it all again.
            let last = store::load_status();
            let canaries = last.canaries.into_iter().filter(|c| c.state == canary::State::Blocked).collect();
            store::save_status(&store::Status {
                running: false,
                canaries,
                refused_under: last.refused_under,
                checked_at: Some(UtcTimestamp::now()),
                ..Default::default()
            });
            // Under Controlled folder access one try per change of its settings, not one a minute.
            let guard = crate::folder_access::settings();
            if AvConfig::load().behaviour.canaries && (guard.is_none() || guard != removed_under) {
                canary::remove(&canary::folders());
                removed_under = guard;
            }
            ask::settle();
            // Nothing watches them while protection is off.
            canary::remove_decoys();
            if stop.wait(Duration::from_secs(60)) {
                return Ok(());
            }
        }
        let cfg = start_learning_clock();
        run_engine(cfg, RunOptions::default(), sink, stop, |d| {
            if let Err(e) = store::record(d.clone()) {
                tracing::warn!(error = %e, "could not record a behaviour detection");
                if d.state == State::Held {
                    // A question nobody can see is never answered: do not leave it frozen.
                    contain::kill_tree(ask::root_of(d));
                }
            }
        })
    }
}

/// Overrides for [`run_engine`], used by `khandaq-agent simulate`.
#[derive(Debug, Default, Clone)]
pub struct RunOptions {
    /// Plant canaries here instead of the people's folders (and no decoys).
    pub canary_folders: Option<Vec<PathBuf>>,
}

/// Places the canaries in `folders`, leaving alone what Windows refused in
/// `last` while its Controlled folder access settings are still the same.
fn plant_canaries(status: &mut store::Status, folders: &[PathBuf], simulated: bool, last: store::Status) {
    let guard = if simulated { None } else { crate::folder_access::settings() };
    let before = if guard.is_some() && guard == last.refused_under { last.canaries } else { Vec::new() };
    status.canaries = canary::plant_guarded(folders, guard.is_some(), &before);
    status.refused_under = guard.filter(|_| status.canaries.iter().any(|c| c.state == canary::State::Blocked));
}

fn placed(status: &store::Status) -> impl Iterator<Item = PathBuf> + '_ {
    status.canaries.iter().filter(|c| c.state == canary::State::Ok).map(|c| c.path.clone())
}

/// The monitor body, shared with `khandaq-agent simulate` (which runs it
/// in-process, unelevated where the OS allows, with its own data folder).
pub fn run_engine(
    cfg: config::Behaviour,
    opts: RunOptions,
    sink: &dyn EventSink,
    stop: &StopToken,
    mut on_detection: impl FnMut(&Detection),
) -> Result<(), CheckError> {
    let platform = ruleset::this_platform();
    let rules = RuleSet::load(platform);
    for p in &rules.problems {
        tracing::warn!("behaviour rule not loaded: {p}");
    }
    let mut status = store::Status {
        running: true,
        rules: rules.len(),
        rule_problems: rules.problems.clone(),
        learning_until: if cfg.learning(UtcTimestamp::now()) { cfg.learning_until() } else { None },
        started_at: Some(UtcTimestamp::now()),
        ..Default::default()
    };
    // `khandaq-agent simulate` plants its canaries elsewhere and touches no homes.
    let simulated = opts.canary_folders.is_some();
    let folders = match opts.canary_folders {
        Some(f) => f,
        None if cfg.canaries => canary::folders(),
        None => Vec::new(),
    };
    plant_canaries(&mut status, &folders, simulated, store::load_status());
    // macOS reports no file reads (see `sources`), so a decoy there would catch nothing.
    let decoys = match (cfg.decoys && !cfg!(target_os = "macos"), simulated) {
        (true, false) => canary::plant_decoys(),
        // Turned off while the service was stopped: undo what is still recorded.
        (false, false) => {
            canary::remove_decoys();
            Vec::new()
        }
        (_, true) => Vec::new(),
    };
    let mut engine = Engine::new(cfg, rules);
    engine.decoys = decoys.iter().map(|d| d.path.display().to_string().to_lowercase()).collect();
    let files = decoys.iter().map(|d| d.path.display().to_string()).collect();
    let watch = sources::ReadWatch::new(engine.rules.read_needles(), files);
    engine.tracker.set_canaries(placed(&status));
    // The lists only, not the whole YARA engine (compiling rules is costly).
    let iocs = crate::ioc::IocSet::load_with(crate::content::active_iocs(&crate::content::content_dir()).as_deref(), &config::iocs_dir());
    engine.set_c2(&iocs.c2_ips);
    engine.procs.seed(crate::procs::snapshot().into_iter().map(|p| ProcessInfo {
        pid: p.pid,
        parent: p.parent,
        image: p.exe.map(|e| e.display().to_string()).unwrap_or(p.name),
        cmdline: p.cmd,
        ..Default::default()
    }));

    // Still frozen from before a restart of the agent.
    store::load().iter().for_each(|d| engine.watch_frozen(d));

    let (tx, rx) = mpsc::sync_channel::<Event>(QUEUE);
    let started = sources::start(tx, stop, &engine.cfg, &watch);
    if started.names.is_empty() {
        return Err(CheckError::Other(format!("no behaviour event source could start: {}", started.problems.join("; "))));
    }
    status.sources = started.names.clone();
    status.sysmon = started.sysmon_note.clone();
    for p in &started.problems {
        tracing::warn!("behaviour source: {p}");
    }
    tracing::info!(sources = ?status.sources, rules = status.rules, canaries = status.canaries.len(), "behaviour protection running");
    store::save_status(&status);

    let mut fx = System;
    let mut mem = memscan::Queue::default();
    let cpu0 = process_cpu();
    let t0 = Instant::now();
    let mut last_housekeeping = Instant::now();
    loop {
        if stop.is_stopped() {
            break;
        }
        let mut out = Output::default();
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(e) => {
                engine.handle(e, &mut fx, &mut out);
                // Drain what is already queued before sampling.
                for e in rx.try_iter().take(4096) {
                    engine.handle(e, &mut fx, &mut out);
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                if !stop.is_stopped() {
                    return Err(CheckError::Other("behaviour event sources stopped".into()));
                }
                break;
            }
        }
        engine.tick(&mut fx, &mut out);
        for (pid, why) in out.memory_scans.drain(..) {
            mem.push(pid, why);
        }
        for d in &out.detections {
            on_detection(d);
            sink.emit(finding(d));
            if matches!(d.state, State::Suspended) {
                // The automatic response stops and quarantines it within seconds.
                crate::respond::wake_response();
            }
            if d.kind == Kind::Network && engine.cfg.block_c2 {
                crate::respond::wake_response();
            }
        }
        if let Some(d) = mem.run_one(&engine) {
            on_detection(&d);
            sink.emit(finding(&d));
        }
        if last_housekeeping.elapsed() >= Duration::from_secs(60) {
            last_housekeeping = Instant::now();
            ask::settle();
            canary::verify(&mut status.canaries);
            let guard = if simulated { None } else { crate::folder_access::settings() };
            if status.canaries.iter().any(|c| match c.state {
                canary::State::Ok | canary::State::Failed => false,
                // Allowed since, or Controlled folder access turned off.
                canary::State::Blocked => guard != status.refused_under,
                canary::State::Missing | canary::State::Changed => true,
            }) {
                let last = status.clone();
                plant_canaries(&mut status, &folders, simulated, last);
                engine.tracker.set_canaries(placed(&status));
            }
            let fresh = AvConfig::load().behaviour;
            if !fresh.enabled {
                tracing::info!("behaviour protection turned off");
                status.running = false;
                store::save_status(&status);
                return Err(CheckError::Other("behaviour protection turned off; waiting".into()));
            }
            if !simulated && fresh.decoys != engine.cfg.decoys {
                // Plant or remove, then restart so the sources watch the right files.
                if !fresh.decoys {
                    canary::remove_decoys();
                }
                status.running = false;
                store::save_status(&status);
                return Err(CheckError::Other("decoy credential setting changed; restarting".into()));
            }
            engine.cfg = config::Behaviour { learning_started: engine.cfg.learning_started, ..fresh };
            status.learning_until = if engine.cfg.learning(UtcTimestamp::now()) { engine.cfg.learning_until() } else { None };
            status.events_seen = engine.events;
            status.checked_at = Some(UtcTimestamp::now());
            if let (Some(a), Some(b)) = (cpu0, process_cpu()) {
                status.cpu_percent = (b.saturating_sub(a).as_secs_f64() / t0.elapsed().as_secs_f64() * 100.0 * 100.0).round() / 100.0;
            }
            status.sources = started.names.clone();
            status.sources.extend(started.dropped().map(|n| format!("dropped {n} events")));
            store::save_status(&status);
        }
    }
    status.running = false;
    status.events_seen = engine.events;
    if let (Some(a), Some(b)) = (cpu0, process_cpu()) {
        status.cpu_percent = (b.saturating_sub(a).as_secs_f64() / t0.elapsed().as_secs_f64().max(0.001) * 100.0 * 100.0).round() / 100.0;
    }
    status.sources.extend(started.dropped().map(|n| format!("dropped {n} events")));
    store::save_status(&status);
    Ok(())
}

#[cfg(test)]
mod tests;
