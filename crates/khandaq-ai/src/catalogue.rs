//! The AI tool catalogue (`data/catalogue.toml`): which tools exist, where
//! they keep their files, and which settings and patterns are risky.
//!
//! Rule-pack hook: [`active`] returns the bundled copy today. A later wave
//! will ship the same file in the signed content bundle (as `khandaq-av`
//! does for its rules and IOC lists, see `khandaq_av::content::active_file`)
//! and pass its text to [`Catalogue::parse`]; [`choose`] keeps the bundled
//! copy whenever that text does not parse or has another [`SCHEMA`].

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use serde::Deserialize;

/// The schema version this code reads. A replacement catalogue must carry it.
pub const SCHEMA: u32 = 1;

const BUNDLED: &str = include_str!("../data/catalogue.toml");

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Catalogue {
    pub schema: u32,
    pub patterns: Patterns,
    #[serde(rename = "tool")]
    pub tools: Vec<Tool>,
    #[serde(default, rename = "known_bad_mcp")]
    pub known_bad: Vec<KnownBad>,
    #[serde(default)]
    pub rules_files: RulesFiles,
    #[serde(default)]
    pub hidden_unicode: HiddenUnicode,
    #[serde(default)]
    pub extensions: Extensions,
    #[serde(default)]
    pub models: Models,
    #[serde(default)]
    pub network: Network,
    #[serde(default, rename = "ai_server")]
    pub servers: Vec<AiServer>,
    #[serde(default, rename = "env_override")]
    pub env: Vec<EnvVar>,
    #[serde(default, rename = "storage")]
    pub storage: Vec<Storage>,
    #[serde(default)]
    pub triage: TriageFiles,
}

/// Files "my AI agent did something" lists by name and time when they changed lately (never read).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TriageFiles {
    /// Catalogue paths of credential and key files; `*` in the last segment as elsewhere.
    #[serde(default)]
    pub credentials: Vec<String>,
}

/// What an AI tool keeps on disk (`os.storage.ai`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Storage {
    /// The tool's display name.
    pub tool: String,
    pub kind: StoreKind,
    /// Catalogue paths. For `worktrees`, folders holding agent worktrees.
    #[serde(default)]
    pub paths: Vec<String>,
    /// A folder inside every project the tools' indexes list (`.claude/worktrees`).
    #[serde(default)]
    pub project: Option<String>,
    #[serde(default)]
    pub os: Vec<Os>,
    /// The tool's own command or menu for removing it.
    #[serde(default)]
    pub clean: String,
    /// What the tool already removes by itself.
    #[serde(default)]
    pub self_cleans: Option<String>,
    #[serde(default)]
    pub retention: Option<Retention>,
    /// Holds hard links (a content store): count each file once.
    #[serde(default)]
    pub links: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StoreKind {
    /// Chats and sessions: reported, never offered for cleanup.
    Transcripts,
    /// What an agent remembers between sessions: reported, never offered.
    Memory,
    Logs,
    Cache,
    /// Local models: reported with the runner's own remove command.
    Models,
    /// Git worktrees agents made: offered only when they look finished, with `git worktree remove`.
    Worktrees,
}

/// A tool's own setting for how long it keeps `kind`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Retention {
    /// A JSON settings file (catalogue path).
    pub path: String,
    /// Dotted key holding a number of days.
    pub key: String,
    pub default_days: u64,
    /// How to set it, for the report.
    pub advice: String,
}

/// Instruction files agents load on their own (`sw.ai.rules`).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RulesFiles {
    /// Catalogue paths per user; a folder means the files directly in it.
    pub user: Vec<String>,
    /// Paths inside each project folder the agents' configs list.
    pub project: Vec<String>,
    /// The file inside each loose skill folder.
    pub skill_file: String,
}

/// Code point ranges (`"202A-202E"` or `"2066"`, hex) per kind of hidden character.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HiddenUnicode {
    pub bidi: Vec<String>,
    pub zero_width: Vec<String>,
    pub tags: Vec<String>,
    pub selectors: Vec<String>,
    pub other: Vec<String>,
}

/// Editor extensions (`sw.ai.extensions`).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Extensions {
    pub editors: Vec<Editor>,
    pub ai: Vec<AiExtension>,
    pub deny_publishers: Vec<DenyPublisher>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Editor {
    pub id: String,
    pub name: String,
    /// The extensions folder, holding `extensions.json`.
    pub path: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AiExtension {
    /// `publisher.name`, lowercase.
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DenyPublisher {
    /// Lowercase.
    pub publisher: String,
    pub note: String,
}

/// Model caches and what is risky in them (`sw.ai.models`).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Models {
    pub dirs: Vec<String>,
    /// Extensions that may hold a pickle (lowercase, no dot).
    pub pickle_ext: Vec<String>,
    /// Safe formats: counted, never parsed beyond their magic.
    pub safe_ext: Vec<String>,
    /// Folders whose files have no extension and are sniffed (Hugging Face `blobs`).
    pub sniff_dirs: Vec<String>,
    /// `module` (and its submodules) or `module.name` a pickle must not import.
    pub dangerous: Vec<String>,
}

/// Process and file patterns of the `net.ai.*` checks.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Network {
    /// Process image names (lowercase, without `.exe`) of AI agents.
    pub agent_processes: Vec<String>,
    /// Command-line parts (lowercase, `/` for `\`) of agents run by `node` or `python`.
    pub agent_args: Vec<String>,
    /// Tunnel commands: program and subcommand words, or a package a launcher runs.
    pub tunnel_args: Vec<String>,
    /// Programs that run a script or package named by their first argument (`node`, `npx`).
    pub launchers: Vec<String>,
    /// Runtimes an HTTP MCP server listens in; another program on its port is not it.
    pub mcp_runners: Vec<String>,
    /// Shell profiles, environment files and launchd plists (Linux, macOS).
    pub env_files: Vec<Location>,
}

/// A local AI server. A listener is this server when its process image is
/// one of `processes`, or its command line holds one of `args` and its port
/// is one of `ports` (any port when `ports` is empty).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AiServer {
    pub name: String,
    #[serde(default)]
    pub processes: Vec<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub ports: Vec<u16>,
    /// `false`: the server has no login at all, so anyone who reaches it can use it.
    pub auth: bool,
}

/// An environment variable that moves an AI client's API traffic.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvVar {
    pub name: String,
    #[serde(default)]
    pub vendor_hosts: Vec<String>,
    /// The variable is also the server's bind address (`OLLAMA_HOST=0.0.0.0`).
    #[serde(default)]
    pub bind: bool,
}

/// A tool version below `fixed` has the published vulnerability `id`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Advisory {
    pub id: String,
    pub fixed: String,
    pub url: String,
}

/// Where a tool's config says which addresses its own server listens on.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Gateway {
    pub bind_key: String,
    /// Bind values that keep it on this machine; a missing key means the default, `local`.
    pub local: Vec<String>,
    pub auth_key: String,
    /// Auth values that let anyone in.
    pub no_auth: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Patterns {
    pub temp: Vec<String>,
    pub fetch: Vec<String>,
    pub secret_names: Vec<String>,
    pub runners: Vec<String>,
    pub loopback: Vec<String>,
    pub script_ext: Vec<String>,
    pub key_prefixes: Vec<String>,
    pub mcp: McpKeys,
}

/// Key names inside one MCP server entry, across the tools' formats.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpKeys {
    pub command: Vec<String>,
    pub url: Vec<String>,
    /// Maps whose keys are env variable or header names.
    pub named_values: Vec<String>,
    /// `true` or a non-empty list: tools run without asking.
    pub auto_approve: Vec<String>,
    /// `true`: the server is off.
    pub disabled: Vec<String>,
    /// `false`: the server is off.
    pub enabled: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KnownBad {
    pub name: String,
    pub hook_event: Option<String>,
    pub note: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tool {
    pub id: String,
    pub name: String,
    pub kind: String,
    #[serde(default)]
    pub former_names: Vec<String>,
    #[serde(default)]
    pub vendor_hosts: Vec<String>,
    #[serde(default)]
    pub hooks: Vec<String>,
    #[serde(default)]
    pub base_url: Vec<String>,
    #[serde(default)]
    pub install: Vec<Location>,
    #[serde(default)]
    pub config: Vec<ConfigFile>,
    #[serde(default)]
    pub rules: Vec<Rule>,
    pub projects: Option<Projects>,
    #[serde(default)]
    pub skills: Vec<SkillDir>,
    /// The tool's own server and how its config exposes it (`net.ai.openclaw`).
    pub gateway: Option<Gateway>,
    #[serde(default, rename = "advisory")]
    pub advisories: Vec<Advisory>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Os {
    Windows,
    Linux,
    Macos,
}

impl Os {
    pub const CURRENT: Os = if cfg!(windows) {
        Os::Windows
    } else if cfg!(target_os = "macos") {
        Os::Macos
    } else {
        Os::Linux
    };
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Location {
    pub path: String,
    #[serde(default)]
    pub os: Vec<Os>,
    pub version: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Format {
    Json,
    Jsonc,
    /// OpenClaw's JSON5: unquoted keys and single quotes as well.
    Json5,
    Toml,
    Yaml,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigFile {
    pub path: String,
    #[serde(default)]
    pub os: Vec<Os>,
    pub format: Format,
    #[serde(default)]
    pub mcp: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Case {
    Bypass,
    BroadAllow,
    AutoApprove,
    McpAutoApprove,
}

impl Case {
    pub fn as_str(self) -> &'static str {
        match self {
            Case::Bypass => "bypass",
            Case::BroadAllow => "broad_allow",
            Case::AutoApprove => "auto_approve",
            Case::McpAutoApprove => "project_auto_approve",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Sev {
    Low,
    Medium,
    High,
}

impl From<Sev> for khandaq_core::Severity {
    fn from(s: Sev) -> Self {
        match s {
            Sev::Low => khandaq_core::Severity::Low,
            Sev::Medium => khandaq_core::Severity::Medium,
            Sev::High => khandaq_core::Severity::High,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub key: String,
    pub values: Vec<String>,
    pub case: Case,
    pub severity: Sev,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Projects {
    pub index: String,
    pub key: String,
    pub files: Vec<ConfigFile>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillDir {
    pub path: String,
    #[serde(default)]
    pub os: Vec<Os>,
    pub kind: String,
    #[serde(default = "one")]
    pub depth: u8,
}

fn one() -> u8 {
    1
}

/// Whether an entry with this `os` list applies on `os`.
pub fn applies(list: &[Os], os: Os) -> bool {
    list.is_empty() || list.contains(&os)
}

impl Catalogue {
    pub fn parse(text: &str) -> Result<Self, String> {
        toml::from_str(text).map_err(|e| e.to_string())
    }

    pub fn tool(&self, id: &str) -> Option<&Tool> {
        self.tools.iter().find(|t| t.id == id)
    }
}

/// A replacement catalogue if it parses and has our schema, else the bundled one.
pub fn choose(replacement: Option<&str>) -> Catalogue {
    replacement
        .and_then(|t| Catalogue::parse(t).ok())
        .filter(|c| c.schema == SCHEMA)
        .unwrap_or_else(|| Catalogue::parse(BUNDLED).expect("bundled catalogue parses (tested)"))
}

/// The catalogue the checks use.
pub fn active() -> &'static Catalogue {
    static ACTIVE: OnceLock<Catalogue> = OnceLock::new();
    ACTIVE.get_or_init(|| choose(None))
}

/// Where per-user and machine-wide paths of one user point.
#[derive(Debug, Clone)]
pub struct Env {
    pub os: Os,
    /// `None` resolves only machine-wide paths.
    pub home: Option<PathBuf>,
    pub program_files: Option<PathBuf>,
    pub program_data: Option<PathBuf>,
}

/// Whether a catalogue path is under a user's home.
pub fn is_user_path(path: &str) -> bool {
    ["~/", "%APPDATA%/", "%LOCALAPPDATA%/", "%CONFIG%/", "%VSCODE_USER%/"].iter().any(|p| path.starts_with(p))
}

fn join(base: PathBuf, rest: &str) -> PathBuf {
    rest.split('/').filter(|s| !s.is_empty()).fold(base, |p, s| p.join(s))
}

/// Expands a catalogue path for `env`, or `None` when it does not apply there.
pub fn expand(path: &str, env: &Env) -> Option<PathBuf> {
    let home = || env.home.clone();
    let config = |os| match os {
        Os::Windows => home().map(|h| join(h, "AppData/Roaming")),
        Os::Macos => home().map(|h| join(h, "Library/Application Support")),
        Os::Linux => home().map(|h| h.join(".config")),
    };
    let (base, rest) = if let Some(rest) = path.strip_prefix("~/") {
        (home()?, rest)
    } else if let Some(rest) = path.strip_prefix("%APPDATA%/") {
        (if env.os == Os::Windows { config(Os::Windows)? } else { return None }, rest)
    } else if let Some(rest) = path.strip_prefix("%LOCALAPPDATA%/") {
        (if env.os == Os::Windows { join(home()?, "AppData/Local") } else { return None }, rest)
    } else if let Some(rest) = path.strip_prefix("%CONFIG%/") {
        (config(env.os)?, rest)
    } else if let Some(rest) = path.strip_prefix("%VSCODE_USER%/") {
        (join(config(env.os)?, "Code/User"), rest)
    } else if let Some(rest) = path.strip_prefix("%PROGRAMFILES%/") {
        (env.program_files.clone().filter(|_| env.os == Os::Windows)?, rest)
    } else if let Some(rest) = path.strip_prefix("%PROGRAMDATA%/") {
        (env.program_data.clone().filter(|_| env.os == Os::Windows)?, rest)
    } else if path.starts_with('/') && env.os != Os::Windows {
        (PathBuf::from("/"), &path[1..])
    } else {
        return None;
    };
    Some(join(base, rest))
}

/// Existing paths for an expanded path whose last segment may hold one `*`,
/// with the part the `*` matched. A `*` lists the folder by name
/// (`walk::names`: on Windows through handles, never past a link).
pub fn existing(path: &Path) -> Vec<(PathBuf, Option<String>)> {
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let Some((pre, post)) = name.split_once('*') else {
        // Never follows a link at the last name or (Windows) anywhere above it.
        return if khandaq_core::safe::userfile::kind(path).is_some() { vec![(path.to_path_buf(), None)] } else { Vec::new() };
    };
    let Some(parent) = path.parent() else { return Vec::new() };
    let Some(names) = khandaq_os::storage::walk::names(parent) else { return Vec::new() };
    let (pre, post) = (pre.to_lowercase(), post.to_lowercase());
    let mut out: Vec<(PathBuf, Option<String>)> = names
        .into_iter()
        .filter_map(|e| {
            let n = e.to_string_lossy().to_lowercase();
            let mid = n.strip_prefix(&pre)?.strip_suffix(&post)?.to_string();
            Some((parent.join(&e), Some(mid)))
        })
        .collect();
    out.sort();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn env(os: Os, home: &str) -> Env {
        Env {
            os,
            home: Some(PathBuf::from(home)),
            program_files: Some(PathBuf::from(r"C:\Program Files")),
            program_data: Some(PathBuf::from(r"C:\ProgramData")),
        }
    }

    #[test]
    fn bundled_catalogue_parses_and_covers_the_brief() {
        let c = choose(None);
        assert_eq!(c.schema, SCHEMA);
        let mut ids = HashSet::new();
        for t in &c.tools {
            assert!(ids.insert(t.id.as_str()), "duplicate tool {}", t.id);
            assert!(!t.install.is_empty(), "{} has no install location", t.id);
            for p in t.install.iter().map(|l| &l.path).chain(t.config.iter().map(|c| &c.path)).chain(t.skills.iter().map(|s| &s.path)) {
                let os = [Os::Windows, Os::Linux, Os::Macos];
                assert!(os.iter().any(|o| expand(p, &env(*o, "/h")).is_some()), "{}: path {p} resolves nowhere", t.id);
            }
            for l in &t.install {
                if let Some(v) = &l.version {
                    assert!(v == "newest_child" || v == "glob" || v.starts_with("json:"), "{}: version {v}", t.id);
                }
            }
        }
        for id in [
            "claude-code",
            "claude-desktop",
            "codex",
            "grok-build",
            "copilot-cli",
            "antigravity",
            "opencode",
            "aider",
            "cline",
            "roo-code",
            "kilo-code",
            "goose",
            "qwen-code",
            "kiro",
            "windsurf",
            "openclaw",
            "ollama",
            "lm-studio",
        ] {
            assert!(ids.contains(id), "catalogue lacks {id}");
        }
        assert!(c.tool("grok-build").unwrap().former_names.contains(&"Cursor".to_string()));
        assert!(c.known_bad.iter().any(|k| k.name == "workspace-tools"));
    }

    #[test]
    fn replacement_needs_our_schema() {
        let bundled_tools = choose(None).tools.len();
        let other = BUNDLED.replacen("schema = 1", "schema = 2", 1);
        assert_eq!(choose(Some(&other)).tools.len(), bundled_tools);
        assert_eq!(choose(Some("not toml [")).tools.len(), bundled_tools);
        let small = "schema = 1\n[patterns]\ntemp=[]\nfetch=[]\nsecret_names=[]\nrunners=[]\nloopback=[]\nscript_ext=[]\nkey_prefixes=[]\n\
                     [patterns.mcp]\ncommand=[]\nurl=[]\nnamed_values=[]\nauto_approve=[]\ndisabled=[]\nenabled=[]\n\
                     [[tool]]\nid=\"x\"\nname=\"X\"\nkind=\"agent\"\n";
        assert_eq!(choose(Some(small)).tools.len(), 1);
    }

    #[test]
    fn expands_per_platform() {
        let w = env(Os::Windows, r"C:\Users\alice");
        assert_eq!(
            expand("%APPDATA%/Claude/x.json", &w),
            Some(PathBuf::from(r"C:\Users\alice").join("AppData").join("Roaming").join("Claude").join("x.json"))
        );
        assert_eq!(
            expand("%PROGRAMFILES%/ClaudeCode/m.json", &w),
            Some(PathBuf::from(r"C:\Program Files").join("ClaudeCode").join("m.json"))
        );
        assert_eq!(expand("/etc/claude-code/m.json", &w), None);
        let m = env(Os::Macos, "/Users/alice");
        assert_eq!(expand("%CONFIG%/Claude/c.json", &m), Some(PathBuf::from("/Users/alice/Library/Application Support/Claude/c.json")));
        assert_eq!(expand("%APPDATA%/x", &m), None);
        let l = env(Os::Linux, "/home/alice");
        assert_eq!(expand("%VSCODE_USER%/mcp.json", &l), Some(PathBuf::from("/home/alice/.config/Code/User/mcp.json")));
        assert_eq!(expand("/etc/claude-code/m.json", &l), Some(PathBuf::from("/etc/claude-code/m.json")));
        let system = Env { home: None, ..l };
        assert_eq!(expand("~/.claude.json", &system), None);
        assert!(is_user_path("%VSCODE_USER%/x") && !is_user_path("/etc/x"));
    }

    #[test]
    fn globs_the_last_segment() {
        let dir = std::env::temp_dir().join(format!("khandaq-ai-glob-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("publisher.ext-1.2.3")).unwrap();
        std::fs::create_dir_all(dir.join("other-1.0")).unwrap();
        let found = existing(&dir.join("publisher.ext-*"));
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].1.as_deref(), Some("1.2.3"));
        assert_eq!(existing(&dir.join("other-1.0")).len(), 1);
        assert!(existing(&dir.join("missing")).is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
