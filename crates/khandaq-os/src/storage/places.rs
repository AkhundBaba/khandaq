//! `data/storage.json`: which developer caches, build folders and memory
//! dump locations the storage reports look at, and the path tokens they use.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use serde::Deserialize;

const BUNDLED: &str = include_str!("../../data/storage.json");

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Places {
    #[serde(rename = "_about")]
    pub about: Vec<String>,
    pub schema: u32,
    pub caches: Vec<Cache>,
    pub containers: Containers,
    pub projects: Projects,
    pub indexer: Indexer,
    pub dumps: Vec<DumpPlace>,
}

/// Developer folders the Windows Search and Defender load reports look for, and their limits.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Indexer {
    pub folders: Vec<String>,
    pub max_folders: usize,
    pub search_process: String,
    /// Average CPU use, as a percentage of one core, from which the indexer counts as busy.
    pub search_cpu_warn: u32,
    pub defender_process: String,
    pub defender_cpu_warn: u32,
    /// Hours a process must have run before its average is judged.
    pub min_hours: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cache {
    pub id: String,
    pub name: String,
    pub paths: Vec<String>,
    #[serde(default)]
    pub os: Vec<String>,
    pub clean: String,
    pub idle_days: u64,
    #[serde(default)]
    pub links: bool,
    #[serde(default)]
    pub self_cleans: Option<String>,
    #[serde(default = "yes")]
    pub offer: bool,
}

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Containers {
    pub path: String,
    pub file: String,
    pub clean: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Projects {
    pub roots: Vec<String>,
    pub max_depth: usize,
    /// Folder names never entered while looking for build folders.
    pub skip: Vec<String>,
    pub folders: Vec<BuildFolder>,
}

/// A build output folder found inside projects (`target`, `node_modules`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuildFolder {
    pub id: String,
    pub name: String,
    /// A file that must be inside it (Cargo writes `CACHEDIR.TAG` into `target`).
    #[serde(default)]
    pub marker: Option<String>,
    /// A file that must be next to it (`package.json`).
    #[serde(default)]
    pub sibling: Option<String>,
    pub clean: String,
    pub min_mb: u64,
    pub idle_days: u64,
    /// A file inside that marks a hard-linked layout (pnpm's `.modules.yaml`).
    #[serde(default)]
    pub links_if: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DumpKind {
    /// A process's memory (WER, apport, systemd-coredump, small kernel dumps).
    User,
    /// Kernel or complete memory (MEMORY.DMP, LiveKernelReports, kdump).
    Kernel,
    /// Everything in memory at hibernation (hiberfil.sys).
    Hibernation,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DumpPlace {
    pub path: String,
    pub names: Vec<String>,
    pub kind: DumpKind,
    pub depth: usize,
    #[serde(default)]
    pub os: Vec<String>,
}

pub fn places() -> &'static Places {
    static P: OnceLock<Places> = OnceLock::new();
    P.get_or_init(|| serde_json::from_str(BUNDLED).expect("data/storage.json parses (tested)"))
}

pub const CURRENT_OS: &str = if cfg!(windows) {
    "windows"
} else if cfg!(target_os = "macos") {
    "macos"
} else {
    "linux"
};

pub fn applies(os_list: &[String], os: &str) -> bool {
    os_list.is_empty() || os_list.iter().any(|o| o == os)
}

/// Machine-wide folders the tokens point to.
#[derive(Debug, Clone, Default)]
pub struct Roots {
    pub system_root: Option<PathBuf>,
    pub system_drive: Option<PathBuf>,
    pub program_data: Option<PathBuf>,
}

impl Roots {
    pub fn detect() -> Self {
        let var = |n: &str| std::env::var_os(n).map(PathBuf::from);
        Roots {
            system_root: var("SystemRoot"),
            // `C:` alone means the current folder on drive C.
            system_drive: std::env::var("SystemDrive").ok().map(|d| PathBuf::from(format!(r"{d}\"))),
            program_data: var("ProgramData"),
        }
    }
}

/// Whether a data path is per user (needs a home).
pub fn is_user_path(path: &str) -> bool {
    ["~/", "%LOCALAPPDATA%/", "%APPDATA%/", "%CACHE%/"].iter().any(|t| path.starts_with(t))
}

/// A data path for `os`, a user's `home` (per-user paths) and the machine's
/// `roots`; `None` when it does not apply there.
pub fn expand(path: &str, os: &str, home: Option<&Path>, roots: &Roots) -> Option<PathBuf> {
    let win = os == "windows";
    let (base, rest): (PathBuf, &str) = if let Some(r) = path.strip_prefix("~/") {
        (home?.to_path_buf(), r)
    } else if let Some(r) = path.strip_prefix("%LOCALAPPDATA%/") {
        (win.then(|| home.map(|h| h.join("AppData").join("Local")))??, r)
    } else if let Some(r) = path.strip_prefix("%APPDATA%/") {
        (win.then(|| home.map(|h| h.join("AppData").join("Roaming")))??, r)
    } else if let Some(r) = path.strip_prefix("%CACHE%/") {
        let rel: &[&str] = match os {
            "windows" => &["AppData", "Local"],
            "macos" => &["Library", "Caches"],
            _ => &[".cache"],
        };
        (rel.iter().fold(home?.to_path_buf(), |p, s| p.join(s)), r)
    } else if let Some(r) = path.strip_prefix("%SYSTEMROOT%") {
        (roots.system_root.clone().filter(|_| win)?, r)
    } else if let Some(r) = path.strip_prefix("%SYSTEMDRIVE%") {
        (roots.system_drive.clone().filter(|_| win)?, r)
    } else if let Some(r) = path.strip_prefix("%PROGRAMDATA%") {
        (roots.program_data.clone().filter(|_| win)?, r)
    } else if path.starts_with('/') && !win {
        (PathBuf::from("/"), path)
    } else {
        return None;
    };
    Some(rest.split('/').filter(|s| !s.is_empty()).fold(base, |p, s| p.join(s)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_data_parses_and_uses_known_tokens() {
        let p: Places = serde_json::from_str(BUNDLED).unwrap();
        assert_eq!(p.schema, 1);
        let roots = Roots { system_root: Some("W".into()), system_drive: Some("D".into()), program_data: Some("P".into()) };
        let paths = p.caches.iter().flat_map(|c| c.paths.iter()).chain(&p.projects.roots).chain(p.dumps.iter().map(|d| &d.path));
        for path in paths {
            let any = ["windows", "linux", "macos"].iter().any(|os| expand(path, os, Some(Path::new("h")), &roots).is_some());
            assert!(any, "{path} expands nowhere");
        }
        assert!(p.caches.iter().all(|c| !c.clean.is_empty() || c.self_cleans.is_some()), "every cache has advice");
    }

    #[test]
    fn tokens() {
        let roots = Roots { system_root: Some(PathBuf::from("W")), ..Roots::default() };
        let h = Some(Path::new("home"));
        assert_eq!(expand("%LOCALAPPDATA%/pip/Cache", "windows", h, &roots), Some(PathBuf::from("home/AppData/Local/pip/Cache")));
        assert_eq!(expand("%LOCALAPPDATA%/pip/Cache", "linux", h, &roots), None);
        assert_eq!(expand("%CACHE%/pip", "macos", h, &roots), Some(PathBuf::from("home/Library/Caches/pip")));
        assert_eq!(expand("%SYSTEMROOT%/Minidump", "windows", None, &roots), Some(PathBuf::from("W/Minidump")));
        assert_eq!(expand("%SYSTEMROOT%", "windows", None, &roots), Some(PathBuf::from("W")));
        assert_eq!(expand("%SYSTEMDRIVE%/dev", "windows", None, &roots), None);
        assert_eq!(expand("/var/crash", "linux", None, &roots), Some(PathBuf::from("/var/crash")));
        assert_eq!(expand("/var/crash", "windows", None, &roots), None);
        assert_eq!(expand("~/.npm", "linux", None, &roots), None);
        assert!(is_user_path("~/x") && !is_user_path("/var/crash"));
    }
}
