//! Normalised behaviour events.
//!
//! Every source (ETW, Sysmon, the Linux proc connector and fanotify, macOS
//! polling) turns what it sees into an [`Event`]: a category, the process it
//! is about, and named fields using Sigma's (Sysmon's) field names, so the
//! same rule matches whichever source produced the event.

use std::collections::BTreeMap;
use std::path::PathBuf;

use khandaq_time::UtcTimestamp;

/// What happened. Maps to a Sigma `logsource.category`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Category {
    /// A process started. Sigma `process_creation`.
    ProcessCreation,
    /// A process exited. Sigma `process_termination`.
    ProcessTermination,
    /// A file was created or written. Sigma `file_event`.
    FileEvent,
    /// A file was renamed. Sigma `file_rename`.
    FileRename,
    /// A file was deleted. Sigma `file_delete`.
    FileDelete,
    /// A DNS name was resolved. Sigma `dns_query`.
    DnsQuery,
    /// An outbound connection. Sigma `network_connection`.
    NetworkConnection,
    /// One process opened another (Sysmon event 10 only). Sigma `process_access`.
    ProcessAccess,
    /// A watched file was opened (credential stores, decoys). Sigma `file_access`.
    FileAccess,
}

impl Category {
    pub fn sigma_name(self) -> &'static str {
        match self {
            Self::ProcessCreation => "process_creation",
            Self::ProcessTermination => "process_termination",
            Self::FileEvent => "file_event",
            Self::FileRename => "file_rename",
            Self::FileDelete => "file_delete",
            Self::DnsQuery => "dns_query",
            Self::NetworkConnection => "network_connection",
            Self::ProcessAccess => "process_access",
            Self::FileAccess => "file_access",
        }
    }

    pub fn from_sigma(name: &str) -> Option<Self> {
        Some(match name {
            "process_creation" => Self::ProcessCreation,
            "process_termination" => Self::ProcessTermination,
            "file_event" | "file_change" => Self::FileEvent,
            "file_rename" => Self::FileRename,
            "file_delete" => Self::FileDelete,
            "dns_query" | "dns" => Self::DnsQuery,
            "network_connection" => Self::NetworkConnection,
            "process_access" => Self::ProcessAccess,
            "file_access" => Self::FileAccess,
            _ => return None,
        })
    }
}

/// Where an event came from, for the detection's evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Etw,
    Sysmon,
    ProcConnector,
    Fanotify,
    Inotify,
    Polling,
    FsEvents,
    Simulator,
    Test,
}

impl Source {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Etw => "etw",
            Self::Sysmon => "sysmon",
            Self::ProcConnector => "proc-connector",
            Self::Fanotify => "fanotify",
            Self::Inotify => "inotify",
            Self::Polling => "polling",
            Self::FsEvents => "fsevents",
            Self::Simulator => "simulator",
            Self::Test => "test",
        }
    }
}

/// One normalised event.
#[derive(Debug, Clone)]
pub struct Event {
    pub category: Category,
    pub source: Source,
    pub at: UtcTimestamp,
    /// The process the event is about (for a process start: the new process).
    pub pid: u32,
    /// Sigma field name -> value. Field names are matched case-insensitively.
    pub fields: BTreeMap<&'static str, String>,
    /// File events: bytes written, when the source knows.
    pub bytes: Option<u64>,
}

impl Event {
    pub fn new(category: Category, source: Source, pid: u32) -> Self {
        let mut fields = BTreeMap::new();
        fields.insert("ProcessId", pid.to_string());
        Self { category, source, at: UtcTimestamp::now(), pid, fields, bytes: None }
    }

    pub fn with(mut self, key: &'static str, value: impl Into<String>) -> Self {
        let v = value.into();
        if !v.is_empty() {
            self.fields.insert(key, v);
        }
        self
    }

    pub fn set(&mut self, key: &'static str, value: impl Into<String>) {
        let v = value.into();
        if !v.is_empty() {
            self.fields.insert(key, v);
        }
    }

    /// A field by Sigma name, case-insensitively.
    pub fn get(&self, key: &str) -> Option<&str> {
        self.fields
            .get(key)
            .map(String::as_str)
            .or_else(|| self.fields.iter().find(|(k, _)| k.eq_ignore_ascii_case(key)).map(|(_, v)| v.as_str()))
    }

    pub fn image(&self) -> Option<&str> {
        self.get("Image")
    }

    /// File events: the file (new name for a rename).
    pub fn target(&self) -> Option<PathBuf> {
        self.get("TargetFilename").map(PathBuf::from)
    }

    pub fn all_values(&self) -> impl Iterator<Item = &str> {
        self.fields.values().map(String::as_str)
    }
}

/// What the engine knows about a running process: enough for rules on the
/// parent and for the process tree shown with a detection.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProcessInfo {
    pub pid: u32,
    pub parent: Option<u32>,
    pub image: String,
    pub cmdline: String,
    pub user: String,
    pub started: Option<UtcTimestamp>,
}

/// Running processes as the event stream has described them.
#[derive(Debug, Default)]
pub struct ProcessTable {
    by_pid: std::collections::HashMap<u32, ProcessInfo>,
    /// Exited processes are kept briefly, so a late file event can still name its image.
    exited: std::collections::VecDeque<(u32, std::time::Instant)>,
}

const MAX_PROCS: usize = 20_000;

impl ProcessTable {
    pub fn seed(&mut self, procs: impl IntoIterator<Item = ProcessInfo>) {
        for p in procs {
            self.by_pid.insert(p.pid, p);
        }
    }

    pub fn started(&mut self, p: ProcessInfo) {
        if self.by_pid.len() >= MAX_PROCS {
            self.reap(std::time::Duration::ZERO);
        }
        self.by_pid.insert(p.pid, p);
    }

    pub fn exited(&mut self, pid: u32) {
        self.exited.push_back((pid, std::time::Instant::now()));
        self.reap(std::time::Duration::from_secs(30));
    }

    fn reap(&mut self, keep: std::time::Duration) {
        while let Some((pid, at)) = self.exited.front().copied() {
            if at.elapsed() < keep {
                break;
            }
            self.exited.pop_front();
            self.by_pid.remove(&pid);
        }
    }

    pub fn get(&self, pid: u32) -> Option<&ProcessInfo> {
        self.by_pid.get(&pid)
    }

    pub fn get_mut(&mut self, pid: u32) -> Option<&mut ProcessInfo> {
        self.by_pid.get_mut(&pid)
    }

    /// `pid` and its ancestors, nearest first (at most 8).
    pub fn ancestry(&self, pid: u32) -> Vec<ProcessInfo> {
        let mut out = Vec::new();
        let mut cur = Some(pid);
        while let Some(p) = cur.and_then(|p| self.by_pid.get(&p)) {
            if out.iter().any(|o: &ProcessInfo| o.pid == p.pid) || out.len() >= 8 {
                break;
            }
            out.push(p.clone());
            cur = p.parent.filter(|pp| *pp != p.pid);
        }
        out
    }

    /// The nearest process in `pid`'s ancestry (itself included) that
    /// `agent_of` names as an AI agent, with that name. The climb stops at a
    /// parent that started after its child, or one seen starting while the
    /// child was already running before the table was seeded: the parent id
    /// was reused after the real parent exited.
    pub fn agent(&self, pid: u32, agent_of: &dyn Fn(&str, &str) -> Option<String>) -> Option<(u32, String)> {
        let mut cur = self.by_pid.get(&pid)?;
        for _ in 0..16 {
            if let Some(name) = agent_of(&cur.image, &cur.cmdline) {
                return Some((cur.pid, name));
            }
            let parent = self.by_pid.get(&cur.parent.filter(|p| *p != cur.pid)?)?;
            let reused = match (parent.started, cur.started) {
                (Some(p), Some(c)) => p > c,
                (Some(_), None) => true,
                (None, _) => false,
            };
            if reused {
                return None;
            }
            cur = parent;
        }
        None
    }

    /// Adds `Image`, `CommandLine`, `ParentImage`, `ParentCommandLine` and
    /// `User` to an event from what the table knows, without overwriting.
    pub fn enrich(&self, e: &mut Event) {
        let Some(p) = self.by_pid.get(&e.pid) else { return };
        for (k, v) in [("Image", &p.image), ("CommandLine", &p.cmdline), ("User", &p.user)] {
            if !e.fields.contains_key(k) && !v.is_empty() {
                e.fields.insert(k, v.clone());
            }
        }
        if let Some(parent) = p.parent.and_then(|pp| self.by_pid.get(&pp)) {
            for (k, v) in [("ParentImage", &parent.image), ("ParentCommandLine", &parent.cmdline)] {
                if !e.fields.contains_key(k) && !v.is_empty() {
                    e.fields.insert(k, v.clone());
                }
            }
            if !e.fields.contains_key("ParentProcessId") {
                e.fields.insert("ParentProcessId", parent.pid.to_string());
            }
        }
    }

    pub fn len(&self) -> usize {
        self.by_pid.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_pid.is_empty()
    }
}

/// The process tree shown with a detection: `pid` and its ancestors, as
/// `name (pid)` joined root first, e.g. `explorer.exe (412) › WINWORD.EXE (980) › cmd.exe (1204)`.
pub fn tree_label(chain: &[ProcessInfo]) -> String {
    chain.iter().rev().map(|p| format!("{} ({})", file_name(&p.image).unwrap_or("?"), p.pid)).collect::<Vec<_>>().join(" › ")
}

pub fn file_name(path: &str) -> Option<&str> {
    path.rsplit(['\\', '/']).next().filter(|s| !s.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fields_are_case_insensitive_and_empty_values_dropped() {
        let e = Event::new(Category::ProcessCreation, Source::Test, 7).with("Image", r"C:\x\cmd.exe").with("CommandLine", "");
        assert_eq!(e.get("image"), Some(r"C:\x\cmd.exe"));
        assert_eq!(e.get("CommandLine"), None);
        assert_eq!(e.get("ProcessId"), Some("7"));
    }

    #[test]
    fn agent_ancestry_stops_at_a_reused_parent_id() {
        let at = |s: i64| Some(UtcTimestamp::from_timestamp_millis(1_800_000_000_000).unwrap() + khandaq_time::Duration::seconds(s));
        let p = |pid, parent, image: &str, started| ProcessInfo { pid, parent, image: image.into(), started, ..Default::default() };
        let is_agent = |image: &str, _: &str| image.ends_with("claude").then(|| "claude".to_string());
        let mut t = ProcessTable::default();
        t.seed([p(1, None, "/sbin/init", None), p(2, Some(1), "/usr/bin/claude", at(10)), p(3, Some(2), "/bin/sh", at(20))]);
        t.seed([p(4, Some(3), "/usr/bin/cat", at(30))]);
        assert_eq!(t.agent(4, &is_agent), Some((2, "claude".into())), "found two levels up");
        assert_eq!(t.agent(2, &is_agent), Some((2, "claude".into())), "the agent itself");
        assert_eq!(t.agent(1, &is_agent), None);
        // Parent 2 started after its child: the id was reused.
        t.seed([p(2, Some(1), "/usr/bin/claude", at(25))]);
        assert_eq!(t.agent(3, &is_agent), None);
        // A child seen before the table was seeded cannot have a parent seen starting later.
        t.seed([p(5, Some(2), "/bin/sh", None)]);
        assert_eq!(t.agent(5, &is_agent), None);
        // Both from the seed (no start times): trusted.
        t.seed([p(6, None, "/usr/bin/claude", None), p(7, Some(6), "/bin/sh", None)]);
        assert_eq!(t.agent(7, &is_agent), Some((6, "claude".into())));
    }

    #[test]
    fn enrich_and_tree() {
        let mut t = ProcessTable::default();
        t.seed([
            ProcessInfo { pid: 1, parent: None, image: r"C:\Windows\explorer.exe".into(), ..Default::default() },
            ProcessInfo {
                pid: 2,
                parent: Some(1),
                image: r"C:\Office\WINWORD.EXE".into(),
                cmdline: "winword a.docm".into(),
                ..Default::default()
            },
            ProcessInfo {
                pid: 3,
                parent: Some(2),
                image: r"C:\Windows\System32\cmd.exe".into(),
                cmdline: "cmd /c x".into(),
                ..Default::default()
            },
        ]);
        let mut e = Event::new(Category::ProcessCreation, Source::Test, 3);
        t.enrich(&mut e);
        assert_eq!(e.get("ParentImage"), Some(r"C:\Office\WINWORD.EXE"));
        assert_eq!(e.get("CommandLine"), Some("cmd /c x"));
        assert_eq!(tree_label(&t.ancestry(3)), "explorer.exe (1) › WINWORD.EXE (2) › cmd.exe (3)");
        t.exited(3);
        assert!(t.get(3).is_some(), "kept briefly after exit");
    }
}
