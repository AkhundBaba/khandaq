//! Reading the machine: user homes, installed tools, config files parsed to
//! JSON values, skill folders. Everything here only reads; the decisions are
//! in the check modules and work on what this returns.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

use crate::catalogue::{self, Catalogue, ConfigFile, Env, Format, Location, Os, Projects, Tool, applies, existing, expand, is_user_path};

/// Config files larger than this are skipped (`~/.claude.json` is the biggest, a few MB at most).
const MAX_CONFIG: u64 = 16 * 1024 * 1024;
/// Projects read per tool and user from an index such as `~/.claude.json`.
const MAX_PROJECTS: usize = 200;

/// A user whose files are read, or the machine itself (`home` `None`).
#[derive(Debug, Clone)]
pub struct User {
    pub name: String,
    pub home: Option<PathBuf>,
}

/// Label for machine-wide files and installs.
pub const SYSTEM: &str = "(all users)";

/// Every readable home folder plus the machine-wide pseudo-user.
pub fn users() -> Vec<User> {
    let mut homes: Vec<PathBuf> = Vec::new();
    let (root, skip): (Option<PathBuf>, &[&str]) = match Os::CURRENT {
        Os::Windows => (
            std::env::var_os("PUBLIC").map(PathBuf::from).and_then(|p| p.parent().map(Path::to_path_buf)),
            &["public", "default", "default user", "all users"],
        ),
        Os::Macos => (Some(PathBuf::from("/Users")), &["shared"]),
        Os::Linux => (Some(PathBuf::from("/home")), &[]),
    };
    if let Some(Ok(rd)) = root.map(fs::read_dir) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_lowercase();
            if !skip.contains(&name.as_str()) && e.file_type().is_ok_and(|t| t.is_dir()) && fs::read_dir(e.path()).is_ok() {
                homes.push(e.path());
            }
        }
    }
    if Os::CURRENT == Os::Linux && fs::read_dir("/root").is_ok() {
        homes.push(PathBuf::from("/root"));
    }
    if let Some(h) = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }) {
        homes.push(PathBuf::from(h));
    }
    // SYSTEM's own profile (the agent's USERPROFILE on Windows) is not a person.
    homes.retain(|h| !h.file_name().is_some_and(|n| n.eq_ignore_ascii_case("systemprofile")));
    homes.sort();
    homes.dedup();
    let mut out: Vec<User> = homes
        .into_iter()
        .map(|h| User { name: h.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(), home: Some(h) })
        .collect();
    out.push(User { name: SYSTEM.to_string(), home: None });
    out
}

pub(crate) fn env_for(user: &User) -> Env {
    Env {
        os: Os::CURRENT,
        home: user.home.clone(),
        program_files: std::env::var_os("ProgramFiles").map(PathBuf::from),
        program_data: std::env::var_os("ProgramData").map(PathBuf::from),
    }
}

/// Whether a catalogue path belongs to this pseudo-user's pass (per-user paths
/// for real users, machine-wide paths for [`SYSTEM`]).
pub(crate) fn mine(path: &str, user: &User) -> bool {
    is_user_path(path) == user.home.is_some()
}

/// A tool found on the machine.
#[derive(Debug, Clone, PartialEq)]
pub struct Found {
    pub tool: String,
    pub name: String,
    pub user: String,
    pub version: Option<String>,
    pub path: PathBuf,
}

/// Version string from a catalogue `version` spec. A `json:` file is read
/// like a config file ([`read_checked`]): one that is a link or belongs to
/// someone else gives no version, and the tool is still listed.
fn read_version(spec: &str, path: &Path, glob: Option<&str>, owner: &Owner) -> Option<String> {
    if let Some(key) = spec.strip_prefix("json:") {
        let Outcome::Text(text) = read_checked(path, owner) else { return None };
        let v: Value = serde_json::from_str(text.trim_start_matches('\u{feff}')).ok()?;
        return v.get(key)?.as_str().map(str::to_string);
    }
    match spec {
        "glob" => glob.map(str::to_string),
        "newest_child" if dir_checked(path, owner) => {
            fs::read_dir(path).ok()?.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).max_by(|a, b| version_cmp(a, b))
        }
        _ => None,
    }
}

/// Compares dotted versions by their numbers, so 2.10.0 sorts after 2.9.1.
pub fn version_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    let nums = |s: &str| {
        s.split(|c: char| !c.is_ascii_digit()).filter(|p| !p.is_empty()).map(|p| p.parse::<u64>().unwrap_or(0)).collect::<Vec<_>>()
    };
    nums(a).cmp(&nums(b))
}

/// Installed tools, one entry per tool and user, with the first version found.
pub fn tools(cat: &Catalogue, users: &[User]) -> Vec<Found> {
    let mut out = Vec::new();
    for user in users {
        let env = env_for(user);
        let owner = owner_of(user);
        for tool in &cat.tools {
            let mut found: Option<Found> = None;
            for loc in tool.install.iter().filter(|l| applies(&l.os, env.os) && mine(&l.path, user)) {
                let Some(p) = expand(&loc.path, &env) else { continue };
                // A `*` lists the parent folder's names.
                if p.file_name().is_some_and(|n| n.to_string_lossy().contains('*')) && !p.parent().is_some_and(|d| dir_checked(d, &owner)) {
                    continue;
                }
                for (path, glob) in existing(&p) {
                    let version = loc.version.as_deref().and_then(|s| read_version(s, &path, glob.as_deref(), &owner));
                    match &mut found {
                        None => {
                            found = Some(Found { tool: tool.id.clone(), name: tool.name.clone(), user: user.name.clone(), version, path })
                        }
                        Some(f) if f.version.is_none() => f.version = version,
                        Some(_) => {}
                    }
                }
            }
            out.extend(found);
        }
    }
    out
}

/// A parsed config file, cut down to the keys the checks read ([`keep`]).
#[derive(Clone)]
pub struct Doc {
    pub tool: String,
    pub tool_name: String,
    pub user: String,
    pub path: PathBuf,
    /// Project folder for project-level files.
    pub project: Option<PathBuf>,
    pub mcp_keys: Vec<String>,
    pub value: Value,
}

/// Leaves `value` out: even cut down, a config may hold things not meant for logs.
impl std::fmt::Debug for Doc {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Doc").field("tool", &self.tool).field("user", &self.user).field("path", &self.path).finish_non_exhaustive()
    }
}

/// Only the parts of `v` at `paths` (dotted, `*` = any one key, a flat dotted
/// key matched whole first, as [`get_all`] reads them), so the rest of a file
/// (`~/.claude.json` history, the API keys in Aider's file) is dropped right
/// after parsing.
pub fn keep(v: &Value, paths: &[&str]) -> Value {
    let mut out = Value::Object(Map::new());
    for path in paths {
        copy(v, path, &mut out);
    }
    out
}

fn copy(v: &Value, path: &str, out: &mut Value) {
    let (Some(obj), Some(dst)) = (v.as_object(), out.as_object_mut()) else { return };
    if let Some(x) = obj.get(path) {
        dst.insert(path.to_string(), x.clone());
        return;
    }
    let (head, rest) = path.split_once('.').unwrap_or((path, ""));
    let keys: Vec<&String> = if head == "*" { obj.keys().collect() } else { obj.get_key_value(head).map(|(k, _)| k).into_iter().collect() };
    for k in keys {
        if rest.is_empty() {
            dst.insert(k.clone(), obj[k].clone());
        } else {
            copy(&obj[k], rest, dst.entry(k.clone()).or_insert_with(|| Value::Object(Map::new())));
        }
    }
}

/// The keys of `tool`'s files that the checks read.
fn wanted<'a>(tool: &'a Tool, file: &'a ConfigFile) -> Vec<&'a str> {
    let mut keys: Vec<&str> = file.mcp.iter().chain(&tool.hooks).chain(&tool.base_url).map(String::as_str).collect();
    keys.extend(tool.rules.iter().map(|r| r.key.as_str()));
    keys.extend(tool.projects.as_ref().map(|p| p.key.as_str()));
    keys.extend(tool.gateway.iter().flat_map(|g| [g.bind_key.as_str(), g.auth_key.as_str()]));
    keys
}

/// Who must own a config file for the agent to read it.
///
/// The agent runs as root or SYSTEM, and project folders come from a user's
/// own config, so a user could point it at (or link to) someone else's file.
/// A file is read only when it is reached without a link in its last name
/// (anywhere on the path on Windows), is a regular file on a disk, and the
/// open handle says it belongs to the user whose home listed it, or to root
/// or an administrator for machine-wide files. All checks run on the handle.
#[derive(Debug, Clone, PartialEq)]
pub enum Owner {
    /// The account whose home this is: its SID (Windows) or uid (Unix).
    #[cfg(windows)]
    User(String),
    #[cfg(unix)]
    User(u32),
    /// Machine-wide files: root, SYSTEM, Administrators or TrustedInstaller.
    Machine,
    /// The account could not be determined: nothing of it is read.
    Unknown,
}

/// The owner a user's files must have. Windows takes the account SID from
/// `ProfileList` (the profile folder itself belongs to SYSTEM, and the owner
/// of NTUSER.DAT is not reliable); Unix takes the owner of the home folder.
pub fn owner_of(user: &User) -> Owner {
    let Some(home) = &user.home else { return Owner::Machine };
    #[cfg(windows)]
    let id = khandaq_core::safe::windows::profile_sid(home);
    #[cfg(unix)]
    let id = {
        use std::os::unix::fs::MetadataExt;
        fs::metadata(home).ok().map(|m| m.uid())
    };
    id.map_or(Owner::Unknown, Owner::User)
}

/// What reading one config file found.
#[derive(Debug, PartialEq)]
pub(crate) enum Outcome {
    Text(String),
    /// There, allowed, but not readable as text.
    Unreadable,
    /// A link or a special file where a config file should be: not read.
    Link,
    /// Missing, too big, or belonging to someone else: skipped silently.
    Skip,
}

#[cfg(windows)]
pub(crate) fn open_checked(path: &Path, owner: &Owner) -> Result<fs::File, Outcome> {
    use khandaq_core::safe::windows as w;
    // FILE_READ_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL.
    const READ: u32 = 0x0001 | 0x0080 | 0x0002_0000;
    if *owner == Owner::Unknown {
        return Err(Outcome::Skip);
    }
    let path = PathBuf::from(path.to_string_lossy().replace('/', "\\"));
    // Opens the name itself (never a link's target), with identification-only
    // impersonation in case the path still reaches a pipe.
    let f = w::open_no_follow(&path, READ).map_err(|_| Outcome::Skip)?;
    // A regular file on a disk whose real path is the one asked for: no
    // junction, symlink or object-manager link anywhere on the way.
    w::verify_file(&f, &path).map_err(|_| Outcome::Link)?;
    let sid = w::owner_sid(&f).map_err(|_| Outcome::Skip)?;
    let allowed = match owner {
        Owner::User(user) => *user == sid,
        _ => w::is_admin_sid(&sid),
    };
    if allowed { Ok(f) } else { Err(Outcome::Skip) }
}

/// Unix: `O_NOFOLLOW` refuses a link as the last name, `O_NOCTTY` keeps a pty
/// from becoming the agent's terminal, `O_NONBLOCK` keeps a FIFO from hanging
/// the scan. Links higher up are followed: the last names are fixed, users
/// cannot make device nodes, and the owner check stops other users' files.
#[cfg(unix)]
pub(crate) fn open_checked(path: &Path, owner: &Owner) -> Result<fs::File, Outcome> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    #[cfg(target_os = "linux")]
    const FLAGS: (i32, i32, i32, i32) = (0o4000, 0o400, 0o400000, 40);
    // macOS and the BSDs: O_NONBLOCK, O_NOCTTY, O_NOFOLLOW, ELOOP.
    #[cfg(not(target_os = "linux"))]
    const FLAGS: (i32, i32, i32, i32) = (0x0004, 0x20000, 0x0100, 62);
    let (nonblock, noctty, nofollow, eloop) = FLAGS;
    let uid = match owner {
        Owner::User(uid) => *uid,
        Owner::Machine => 0,
        Owner::Unknown => return Err(Outcome::Skip),
    };
    let f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(nonblock | noctty | nofollow)
        .open(path)
        .map_err(|e| if e.raw_os_error() == Some(eloop) { Outcome::Link } else { Outcome::Skip })?;
    let m = f.metadata().map_err(|_| Outcome::Skip)?;
    if !m.is_file() {
        return Err(Outcome::Link);
    }
    if m.uid() == uid { Ok(f) } else { Err(Outcome::Skip) }
}

/// Whether a folder from a user-controlled path may be listed: a real folder
/// (not itself a link or junction; on Windows no link anywhere on the path)
/// owned by `owner`, or by root or an administrator for machine-wide folders.
/// Only names are read below it, and entries are never followed
/// (`DirEntry::file_type` does not follow links), so only the top needs this.
#[cfg(windows)]
pub(crate) fn dir_checked(dir: &Path, owner: &Owner) -> bool {
    use khandaq_core::safe::windows as w;
    let dir = PathBuf::from(dir.to_string_lossy().replace('/', "\\"));
    let Ok(sid) = w::open_dir_locked(&dir).and_then(|d| w::owner_sid(&d)) else { return false };
    match owner {
        Owner::User(user) => *user == sid,
        Owner::Machine => w::is_admin_sid(&sid),
        Owner::Unknown => false,
    }
}

/// Unix: as on Windows, but a link higher up the path is followed (as for
/// config files). shortcut: checked by path, then listed by path; a swap in
/// between could only show another folder's names, never contents. Use an
/// fd-based listing (openat + fdopendir) if names ever become sensitive.
#[cfg(unix)]
pub(crate) fn dir_checked(dir: &Path, owner: &Owner) -> bool {
    use std::os::unix::fs::MetadataExt;
    let uid = match owner {
        Owner::User(uid) => *uid,
        Owner::Machine => 0,
        Owner::Unknown => return false,
    };
    fs::symlink_metadata(dir).is_ok_and(|m| m.file_type().is_dir() && m.uid() == uid)
}

/// Reads a config file that [`open_checked`] allows, up to [`MAX_CONFIG`].
fn read_checked(path: &Path, owner: &Owner) -> Outcome {
    read_text(path, owner, MAX_CONFIG)
}

/// Reads a text file that [`open_checked`] allows, if it is at most `cap` bytes.
pub(crate) fn read_text(path: &Path, owner: &Owner, cap: u64) -> Outcome {
    let mut f = match open_checked(path, owner) {
        Ok(f) => f,
        Err(r) => return r,
    };
    if f.metadata().map_or(true, |m| m.len() > cap) {
        return Outcome::Skip;
    }
    let mut text = String::new();
    match f.read_to_string(&mut text) {
        Ok(_) => Outcome::Text(text),
        Err(_) => Outcome::Unreadable,
    }
}

/// (user, path, text) of every file at `locations` that exists: per-user
/// paths for each user, machine-wide ones once, with the owner checks of
/// [`read_checked`]. A `*` in the last segment lists that folder.
pub fn texts(locations: &[Location], users: &[User]) -> Vec<(String, PathBuf, String)> {
    let mut out = Vec::new();
    for user in users {
        let env = env_for(user);
        let owner = owner_of(user);
        for loc in locations.iter().filter(|l| applies(&l.os, env.os) && mine(&l.path, user)) {
            let Some(p) = expand(&loc.path, &env) else { continue };
            if p.file_name().is_some_and(|n| n.to_string_lossy().contains('*')) && !p.parent().is_some_and(|d| dir_checked(d, &owner)) {
                continue;
            }
            for (path, _) in existing(&p) {
                if let Outcome::Text(text) = read_checked(&path, &owner) {
                    out.push((user.name.clone(), path, text));
                }
            }
        }
    }
    out
}

/// A config file that exists but was not read: (tool, user, path and why).
pub type Unreadable = (String, String, String);

/// Every config file of every tool that exists, parsed, and the paths that did not parse.
pub fn docs(cat: &Catalogue, users: &[User]) -> (Vec<Doc>, Vec<Unreadable>) {
    let mut docs = Vec::new();
    let mut unreadable = Vec::new();
    for user in users {
        let env = env_for(user);
        let owner = owner_of(user);
        for tool in &cat.tools {
            for file in tool.config.iter().filter(|f| applies(&f.os, env.os) && mine(&f.path, user)) {
                if let Some(path) = expand(&file.path, &env) {
                    read_doc(tool, user, &owner, file, path, None, &mut docs, &mut unreadable);
                }
            }
            let Some(projects) = &tool.projects else { continue };
            let Some(index) = expand(&projects.index, &env).filter(|_| mine(&projects.index, user)) else { continue };
            let known = docs.iter().find(|d| d.path == index && d.project.is_none()).map(|d| d.value.clone());
            let Some(v) = known.or_else(|| read_index(projects, &index, &owner)) else { continue };
            // Each file is checked in `read_doc`; a folder that is not there simply has no files.
            for dir in &project_dirs(projects, &v) {
                for file in projects.files.iter().filter(|f| applies(&f.os, env.os)) {
                    let path = file.path.split('/').fold(dir.clone(), |p, s| p.join(s));
                    read_doc(tool, user, &owner, file, path, Some(dir.clone()), &mut docs, &mut unreadable);
                }
            }
        }
    }
    (docs, unreadable)
}

fn read_index(projects: &Projects, index: &Path, owner: &Owner) -> Option<Value> {
    let Outcome::Text(text) = read_checked(index, owner) else { return None };
    parse(if projects.index.ends_with(".toml") { Format::Toml } else { Format::Json }, &text)
}

/// The absolute project folders an index lists (at most [`MAX_PROJECTS`]).
fn project_dirs(projects: &Projects, index: &Value) -> Vec<PathBuf> {
    let dirs = index.get(&projects.key).and_then(Value::as_object).into_iter().flatten().map(|(k, _)| PathBuf::from(k));
    dirs.filter(|d| local_path(d)).take(MAX_PROJECTS).collect()
}

/// An absolute path on a local drive. On Windows only `C:\...` forms count:
/// opening (even probing) a UNC or WebDAV path such as `\\host\share` makes
/// the agent connect out and authenticate as the machine account before any
/// owner check, and `\\?\` or `\\.\` paths reach devices. The index is
/// written by the user, so these are dropped unread.
fn local_path(p: &Path) -> bool {
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};
        matches!(p.components().next(), Some(Component::Prefix(x)) if matches!(x.kind(), Prefix::Disk(_))) && p.is_absolute()
    }
    #[cfg(not(windows))]
    p.is_absolute()
}

/// Every project folder any tool's index lists for `user`, once each. Files
/// in them must still pass [`open_checked`] with the user's [`Owner`].
pub(crate) fn projects(cat: &Catalogue, user: &User, owner: &Owner) -> Vec<PathBuf> {
    let env = env_for(user);
    let mut out: Vec<PathBuf> = Vec::new();
    for projects in cat.tools.iter().filter_map(|t| t.projects.as_ref()) {
        let Some(index) = expand(&projects.index, &env).filter(|_| mine(&projects.index, user)) else { continue };
        for d in read_index(projects, &index, owner).map(|v| project_dirs(projects, &v)).unwrap_or_default() {
            if !out.contains(&d) {
                out.push(d);
            }
        }
    }
    out
}

#[allow(clippy::too_many_arguments)] // one call site per kind of file; a struct would only rename them
fn read_doc(
    tool: &Tool,
    user: &User,
    owner: &Owner,
    file: &ConfigFile,
    path: PathBuf,
    project: Option<PathBuf>,
    docs: &mut Vec<Doc>,
    unreadable: &mut Vec<Unreadable>,
) {
    if docs.iter().any(|d| d.path == path && d.tool == tool.id) {
        return;
    }
    let text = match read_checked(&path, owner) {
        Outcome::Text(t) => Some(t),
        Outcome::Unreadable => None,
        Outcome::Link => {
            let shown = format!("{} (not read: a link or special file)", path.display());
            unreadable.push((tool.name.clone(), user.name.clone(), shown));
            return;
        }
        Outcome::Skip => return,
    };
    match text.and_then(|t| parse(file.format, &t)).map(|v| keep(&v, &wanted(tool, file))) {
        Some(value) => docs.push(Doc {
            tool: tool.id.clone(),
            tool_name: tool.name.clone(),
            user: user.name.clone(),
            path,
            project,
            mcp_keys: file.mcp.clone(),
            value,
        }),
        None => unreadable.push((tool.name.clone(), user.name.clone(), path.display().to_string())),
    }
}

/// Parses a config file's text into a JSON value; empty files are empty objects.
pub fn parse(format: Format, text: &str) -> Option<Value> {
    let text = text.trim_start_matches('\u{feff}');
    if text.trim().is_empty() {
        return Some(Value::Object(Default::default()));
    }
    match format {
        // Some "json" files carry comments anyway (Copilot CLI's config.json).
        Format::Json | Format::Jsonc => serde_json::from_str(&strip_jsonc(text)).ok(),
        Format::Json5 => serde_json::from_str(&strip_jsonc(&json5_quotes(text))).ok(),
        Format::Toml => serde_json::to_value(toml::from_str::<toml::Table>(text).ok()?).ok(),
        Format::Yaml => yaml_rust2::YamlLoader::load_from_str(text).ok()?.into_iter().next().map(|y| yaml_to_json(&y)),
    }
}

fn yaml_to_json(y: &yaml_rust2::Yaml) -> Value {
    use yaml_rust2::Yaml;
    match y {
        Yaml::String(s) => Value::String(s.clone()),
        Yaml::Real(s) => s.parse::<f64>().ok().and_then(serde_json::Number::from_f64).map_or(Value::String(s.clone()), Value::Number),
        Yaml::Integer(i) => Value::from(*i),
        Yaml::Boolean(b) => Value::Bool(*b),
        Yaml::Array(a) => Value::Array(a.iter().map(yaml_to_json).collect()),
        Yaml::Hash(h) => Value::Object(
            h.iter()
                .map(|(k, v)| {
                    let key = match k {
                        Yaml::String(s) | Yaml::Real(s) => s.clone(),
                        Yaml::Integer(i) => i.to_string(),
                        Yaml::Boolean(b) => b.to_string(),
                        _ => String::new(),
                    };
                    (key, yaml_to_json(v))
                })
                .collect(),
        ),
        _ => Value::Null,
    }
}

/// The JSON5 that OpenClaw writes, one step closer to JSON: unquoted keys
/// and single-quoted strings get double quotes. Comments and trailing commas
/// are left for [`strip_jsonc`]. Hex numbers, `Infinity` and multi-line
/// strings are not handled (such a file shows as unreadable).
pub fn json5_quotes(text: &str) -> String {
    let c: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len() + 16);
    let mut i = 0;
    // The last significant character outside strings and comments.
    let mut last = ' ';
    while i < c.len() {
        let ch = c[i];
        if ch == '/' && c.get(i + 1) == Some(&'/') {
            while i < c.len() && c[i] != '\n' {
                out.push(c[i]);
                i += 1;
            }
            continue;
        }
        if ch == '/' && c.get(i + 1) == Some(&'*') {
            out.push_str("/*");
            i += 2;
            while i < c.len() && !(c[i] == '*' && c.get(i + 1) == Some(&'/')) {
                out.push(c[i]);
                i += 1;
            }
            out.push_str("*/");
            i += 2;
            continue;
        }
        if ch == '"' || ch == '\'' {
            out.push('"');
            i += 1;
            while i < c.len() && c[i] != ch {
                if c[i] == '\\' && i + 1 < c.len() {
                    // `\'` needs no escape in a double-quoted string.
                    if c[i + 1] != '\'' {
                        out.push('\\');
                    }
                    out.push(c[i + 1]);
                    i += 2;
                    continue;
                }
                if c[i] == '"' {
                    out.push('\\');
                }
                out.push(c[i]);
                i += 1;
            }
            out.push('"');
            i += 1;
            last = '"';
            continue;
        }
        if (ch.is_alphabetic() || ch == '_' || ch == '$') && (last == '{' || last == ',') {
            let start = i;
            while i < c.len() && (c[i].is_alphanumeric() || c[i] == '_' || c[i] == '$') {
                i += 1;
            }
            let word: String = c[start..i].iter().collect();
            let mut j = i;
            while j < c.len() && c[j].is_whitespace() {
                j += 1;
            }
            if c.get(j) == Some(&':') {
                out.push('"');
                out.push_str(&word);
                out.push('"');
            } else {
                out.push_str(&word);
            }
            last = 'w';
            continue;
        }
        if !ch.is_whitespace() {
            last = ch;
        }
        out.push(ch);
        i += 1;
    }
    out
}

/// JSON with `//` and `/* */` comments and trailing commas, made plain JSON.
pub fn strip_jsonc(text: &str) -> String {
    let b = text.as_bytes();
    let mut no_comments = Vec::with_capacity(b.len());
    let (mut i, mut in_str) = (0, false);
    while i < b.len() {
        let c = b[i];
        if in_str {
            no_comments.push(c);
            if c == b'\\' && i + 1 < b.len() {
                no_comments.push(b[i + 1]);
                i += 1;
            } else if c == b'"' {
                in_str = false;
            }
        } else if c == b'"' {
            in_str = true;
            no_comments.push(c);
        } else if c == b'/' && b.get(i + 1) == Some(&b'/') {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        } else if c == b'/' && b.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                i += 1;
            }
            i += 2;
            continue;
        } else {
            no_comments.push(c);
        }
        i += 1;
    }
    // Trailing commas: a comma whose next non-space byte closes an object or array.
    let mut out = Vec::with_capacity(no_comments.len());
    let mut in_str = false;
    let mut escaped = false;
    for (i, &c) in no_comments.iter().enumerate() {
        if in_str {
            in_str = escaped || c != b'"';
            escaped = !escaped && c == b'\\';
        } else if c == b'"' {
            in_str = true;
        } else if c == b',' && matches!(no_comments[i + 1..].iter().find(|x| !x.is_ascii_whitespace()), Some(b'}' | b']')) {
            continue;
        }
        out.push(c);
    }
    String::from_utf8(out).unwrap_or_default()
}

/// Values at a dotted key; `*` matches any one key, and a flat key that
/// contains dots (VS Code's `"chat.tools.autoApprove"`) is matched whole.
pub fn get_all<'a>(v: &'a Value, path: &str) -> Vec<&'a Value> {
    if path.is_empty() {
        return vec![v];
    }
    let Some(obj) = v.as_object() else { return Vec::new() };
    if let Some(x) = obj.get(path) {
        return vec![x];
    }
    let (head, rest) = path.split_once('.').unwrap_or((path, ""));
    if head == "*" {
        obj.values().flat_map(|x| get_all(x, rest)).collect()
    } else {
        obj.get(head).map(|x| get_all(x, rest)).unwrap_or_default()
    }
}

/// A skill, plugin or extension folder.
#[derive(Debug, Clone, PartialEq)]
pub struct Skill {
    pub tool: String,
    pub tool_name: String,
    pub user: String,
    pub kind: String,
    /// Folder the items were found in.
    pub root: PathBuf,
    pub name: String,
    /// Parent folder name for nested layouts (a plugin's marketplace).
    pub source: Option<String>,
    /// Files that run code, relative to the item folder (at most a few listed).
    pub scripts: Vec<String>,
}

/// Every item in every skill folder of every tool.
pub fn skills(cat: &Catalogue, users: &[User]) -> Vec<Skill> {
    let mut out = Vec::new();
    for user in users {
        let env = env_for(user);
        let owner = owner_of(user);
        for tool in &cat.tools {
            for dir in tool.skills.iter().filter(|s| applies(&s.os, env.os) && mine(&s.path, user)) {
                let Some(root) = expand(&dir.path, &env).filter(|r| dir_checked(r, &owner)) else { continue };
                let mut items: Vec<(PathBuf, Option<String>)> = subdirs(&root).into_iter().map(|p| (p, None)).collect();
                for _ in 1..dir.depth {
                    items = items
                        .into_iter()
                        .flat_map(|(p, _)| {
                            let src = p.file_name().map(|n| n.to_string_lossy().into_owned());
                            subdirs(&p).into_iter().map(move |c| (c, src.clone()))
                        })
                        .collect();
                }
                for (path, source) in items {
                    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                    if name.starts_with('.') {
                        continue;
                    }
                    out.push(Skill {
                        tool: tool.id.clone(),
                        tool_name: tool.name.clone(),
                        user: user.name.clone(),
                        kind: dir.kind.clone(),
                        root: root.clone(),
                        name,
                        source,
                        scripts: scripts(&path, &cat.patterns.script_ext),
                    });
                }
            }
        }
    }
    out
}

fn subdirs(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> =
        fs::read_dir(dir).into_iter().flatten().flatten().filter(|e| e.file_type().is_ok_and(|t| t.is_dir())).map(|e| e.path()).collect();
    v.sort();
    v
}

/// Files under `dir` (4 levels, 2000 entries at most) whose extension runs code.
pub fn scripts(dir: &Path, exts: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![(dir.to_path_buf(), 0)];
    let mut seen = 0;
    while let Some((d, depth)) = stack.pop() {
        for e in fs::read_dir(&d).into_iter().flatten().flatten() {
            seen += 1;
            if seen > 2000 {
                return out;
            }
            let p = e.path();
            // Symlinks are not followed: a link out of the folder is not the skill's own code.
            match e.file_type() {
                Ok(t) if t.is_dir() && depth < 4 && e.file_name() != "node_modules" && e.file_name() != ".git" => {
                    stack.push((p, depth + 1))
                }
                Ok(t) if t.is_file() => {
                    let ext = p.extension().map(|x| x.to_string_lossy().to_lowercase()).unwrap_or_default();
                    if exts.contains(&ext) {
                        out.push(p.strip_prefix(dir).unwrap_or(&p).to_string_lossy().replace('\\', "/"));
                    }
                }
                _ => {}
            }
        }
    }
    out.sort();
    out
}

/// The catalogue in use, for the checks.
pub fn catalogue() -> &'static Catalogue {
    catalogue::active()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn reads_openclaw_json5() {
        let text = "// OpenClaw\n{\n  agents: { defaults: { workspace: '~/.openclaw/workspace' } },\n  channels: { whatsapp: { allowFrom: ['+15550100', \"it's\"], }, },\n  $x_1: 'a \\'q\\' \"d\"',\n}\n";
        assert_eq!(
            parse(Format::Json5, text),
            Some(
                json!({"agents": {"defaults": {"workspace": "~/.openclaw/workspace"}}, "channels": {"whatsapp": {"allowFrom": ["+15550100", "it's"]}}, "$x_1": "a 'q' \"d\""})
            )
        );
    }

    #[test]
    fn keeps_only_the_keys_checks_read() {
        let v = json!({
            "mcpServers": {"a": {"command": "x"}},
            "projects": {"/p": {"mcpServers": {"b": {}}, "history": ["secret prompt"]}},
            "openai-api-key": "sk-example",
            "chat.tools.autoApprove": true,
            "env": {"ANTHROPIC_BASE_URL": "https://gw.example.net", "OTHER": "x"}
        });
        let kept = keep(&v, &["mcpServers", "projects.*.mcpServers", "chat.tools.autoApprove", "env.ANTHROPIC_BASE_URL", "missing.key"]);
        assert_eq!(
            kept,
            json!({
                "mcpServers": {"a": {"command": "x"}},
                "projects": {"/p": {"mcpServers": {"b": {}}}},
                "chat.tools.autoApprove": true,
                "env": {"ANTHROPIC_BASE_URL": "https://gw.example.net"}
            })
        );
    }

    /// A fresh folder under the system temp folder, removed at the end.
    struct Scratch(PathBuf);
    impl Scratch {
        fn new(name: &str) -> Self {
            let p = std::env::temp_dir().join(format!("khandaq-ai-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Scratch(p)
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// Makes `link` a folder link to `target` (a junction on Windows).
    fn link_dir(target: &Path, link: &Path) {
        #[cfg(windows)]
        {
            fs::create_dir(link).unwrap();
            khandaq_core::safe::windows::set_mount_point(link, target).unwrap();
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink(target, link).unwrap();
    }

    /// The owner the test's own files have (the account running the tests).
    pub(crate) fn me(file: &Path) -> Owner {
        #[cfg(windows)]
        {
            let f = khandaq_core::safe::windows::open_no_follow(file, 0x0002_0000).unwrap();
            Owner::User(khandaq_core::safe::windows::owner_sid(&f).unwrap())
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Owner::User(fs::metadata(file).unwrap().uid())
        }
    }

    #[test]
    fn reads_only_the_owners_plain_files() {
        let home = Scratch::new("home");
        let real = home.0.join("project");
        fs::create_dir(&real).unwrap();
        let body = r#"{"mcpServers": {}}"#;
        let file = real.join(".mcp.json");
        fs::write(&file, body).unwrap();
        let owner = me(&file);
        assert_eq!(read_checked(&file, &owner), Outcome::Text(body.to_string()));
        assert_eq!(read_checked(&real.join("missing.json"), &owner), Outcome::Skip);
        // Someone else's account: the same file is not read.
        #[cfg(windows)]
        let other = Owner::User("S-1-5-21-1111111111-2222222222-3333333333-1001".into());
        #[cfg(unix)]
        let other = Owner::User(match owner {
            Owner::User(u) => u + 1,
            _ => unreachable!(),
        });
        assert_eq!(read_checked(&file, &other), Outcome::Skip);
        assert_eq!(read_checked(&file, &Owner::Unknown), Outcome::Skip);
        // Machine-wide files must belong to root or an administrator, not to this user.
        if !khandaq_core::platform::is_elevated() {
            assert_eq!(read_checked(&file, &Owner::Machine), Outcome::Skip);
        }
    }

    /// Folders whose names are listed (skills, `newest_child`, globs) must be
    /// real folders of the owner, not links to someone else's.
    #[test]
    fn listed_folders_follow_the_same_rule() {
        let home = Scratch::new("dirs");
        let real = home.0.join("skills");
        fs::create_dir_all(real.join("2.0.1")).unwrap();
        fs::create_dir_all(real.join("10.0.0")).unwrap();
        let owner = me(&real);
        assert!(dir_checked(&real, &owner));
        assert_eq!(read_version("newest_child", &real, None, &owner).as_deref(), Some("10.0.0"));
        let link = home.0.join("linked");
        link_dir(&real, &link);
        assert!(!dir_checked(&link, &owner), "a linked folder is not listed");
        assert_eq!(read_version("newest_child", &link, None, &owner), None);
        assert!(!dir_checked(&real, &Owner::Unknown));
        #[cfg(windows)]
        let other = Owner::User("S-1-5-21-1111111111-2222222222-3333333333-1001".into());
        #[cfg(unix)]
        let other = Owner::User(match owner {
            Owner::User(u) => u + 1,
            _ => unreachable!(),
        });
        assert!(!dir_checked(&real, &other), "someone else's folder is not listed");
        if !khandaq_core::platform::is_elevated() {
            assert!(!dir_checked(&real, &Owner::Machine));
        }
    }

    /// Unix end to end: a skills folder that is a link to another folder lists nothing.
    #[cfg(unix)]
    #[test]
    fn a_linked_skills_folder_lists_nothing() {
        let home = Scratch::new("skilllink");
        let elsewhere = home.0.join("elsewhere");
        fs::create_dir_all(elsewhere.join("victim-skill")).unwrap();
        fs::create_dir_all(home.0.join(".claude")).unwrap();
        let cat = crate::catalogue::choose(None);
        let user = User { name: "alice".into(), home: Some(home.0.clone()) };
        link_dir(&elsewhere, &home.0.join(".claude/skills"));
        assert!(skills(&cat, std::slice::from_ref(&user)).iter().all(|s| s.name != "victim-skill"));
        fs::remove_file(home.0.join(".claude/skills")).unwrap();
        fs::create_dir_all(home.0.join(".claude/skills/mine")).unwrap();
        assert!(skills(&cat, std::slice::from_ref(&user)).iter().any(|s| s.name == "mine"));
    }

    /// Version files are opened by the same rules as config files, and the tool is still found.
    #[test]
    fn version_files_follow_the_same_rule() {
        let home = Scratch::new("version");
        let real = home.0.join("real");
        fs::create_dir(&real).unwrap();
        let pkg = real.join("package.json");
        fs::write(&pkg, r#"{"version": "1.2.3"}"#).unwrap();
        let owner = me(&pkg);
        assert_eq!(read_version("json:version", &pkg, None, &owner).as_deref(), Some("1.2.3"));
        let link = home.0.join("link");
        link_dir(&real, &link);
        // Windows refuses a link anywhere on the path; Unix follows a folder
        // link higher up (see `open_checked`) and relies on the owner check.
        let expect = if cfg!(windows) { None } else { Some("1.2.3") };
        assert_eq!(read_version("json:version", &link.join("package.json"), None, &owner).as_deref(), expect);
        // On Unix a link as the file itself is refused.
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&pkg, home.0.join("package.json")).unwrap();
            assert_eq!(read_version("json:version", &home.0.join("package.json"), None, &owner), None);
        }

        let cat = Catalogue::parse(
            "schema = 1\n[patterns]\ntemp=[]\nfetch=[]\nsecret_names=[]\nrunners=[]\nloopback=[]\nscript_ext=[]\nkey_prefixes=[]\n\
             [patterns.mcp]\ncommand=[]\nurl=[]\nnamed_values=[]\nauto_approve=[]\ndisabled=[]\nenabled=[]\n\
             [[tool]]\nid=\"t\"\nname=\"T\"\nkind=\"agent\"\ninstall=[{ path = \"~/link/package.json\", version = \"json:version\" }]\n",
        )
        .unwrap();
        let found = tools(&cat, &[User { name: "alice".into(), home: Some(home.0.clone()) }]);
        assert_eq!(found.len(), 1, "the tool is found from the path alone");
        assert_eq!(found[0].version.as_deref(), expect);
    }

    /// Windows: a junction anywhere on the path is refused, even to the user's own file.
    #[cfg(windows)]
    #[test]
    fn refuses_a_junction_on_the_path() {
        let home = Scratch::new("junction");
        let real = home.0.join("project");
        fs::create_dir(&real).unwrap();
        let file = real.join(".mcp.json");
        fs::write(&file, b"{}").unwrap();
        let owner = me(&file);
        let link = home.0.join("link");
        link_dir(&real, &link);
        assert!(link.join(".mcp.json").exists());
        assert_eq!(read_checked(&link.join(".mcp.json"), &owner), Outcome::Link);
        // And a junction to a system folder the user can name.
        let sys = home.0.join("sys");
        link_dir(Path::new(&std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into())), &sys);
        assert_eq!(read_checked(&sys.join("win.ini"), &owner), Outcome::Link);
    }

    /// Windows: the account comes from ProfileList, never from who owns
    /// NTUSER.DAT, and only account SIDs count.
    #[cfg(windows)]
    #[test]
    fn profile_accounts_are_real_accounts() {
        use khandaq_core::safe::windows::account_sid;
        assert!(account_sid("S-1-5-21-1111111111-2222222222-3333333333-1001"));
        assert!(account_sid("S-1-12-1-1111111111-2222222222-3333333333-4444444444"));
        for sid in ["S-1-5-18", "S-1-5-32-544", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464", "S-1-5-21-1-2"] {
            assert!(!account_sid(sid), "{sid}");
        }
        // A folder that is no profile, even with an Administrators-owned NTUSER.DAT
        // in it (as after a profile migration), stands for nobody.
        let home = Scratch::new("noprofile");
        fs::write(home.0.join("NTUSER.DAT"), b"").unwrap();
        assert_eq!(owner_of(&User { name: "x".into(), home: Some(home.0.clone()) }), Owner::Unknown);
        assert_eq!(owner_of(&User { name: SYSTEM.into(), home: None }), Owner::Machine);
    }

    /// Unix: a link as the last name is refused and reported, even to the
    /// user's own file, and a FIFO does not hang the scan.
    #[cfg(unix)]
    #[test]
    fn refuses_links_and_special_files() {
        let home = Scratch::new("links");
        let real = home.0.join("real.json");
        fs::write(&real, b"{}").unwrap();
        let owner = me(&real);
        std::os::unix::fs::symlink(&real, home.0.join(".mcp.json")).unwrap();
        assert_eq!(read_checked(&home.0.join(".mcp.json"), &owner), Outcome::Link);
        std::os::unix::fs::symlink("/etc/passwd", home.0.join("settings.json")).unwrap();
        assert_eq!(read_checked(&home.0.join("settings.json"), &owner), Outcome::Link);
        let fifo = home.0.join("config.toml");
        let made = std::process::Command::new("mkfifo").arg(&fifo).status().is_ok_and(|s| s.success());
        if made {
            assert_eq!(read_checked(&fifo, &owner), Outcome::Link);
        }
        // A folder link higher up is followed; the owner check still applies.
        let dir = home.0.join("project");
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join(".mcp.json"), b"{}").unwrap();
        link_dir(&dir, &home.0.join("linked"));
        assert_eq!(read_checked(&home.0.join("linked").join(".mcp.json"), &owner), Outcome::Text("{}".into()));
    }

    /// Project folders from a user's index: no network or device paths, even before any check.
    #[test]
    fn project_folders_are_local_paths() {
        let projects = crate::catalogue::choose(None).tool("claude-code").unwrap().projects.clone().unwrap();
        #[cfg(windows)]
        {
            let index = json!({"projects": {
                r"C:\work\app": {},
                r"\\example.invalid\share\p": {},
                r"\\example.invalid@SSL\DavWWWRoot\p": {},
                r"\\?\UNC\example.invalid\share": {},
                r"\\?\C:\work\other": {},
                r"\\.\pipe\x": {},
                r"\work\noprefix": {},
                "relative\\p": {}
            }});
            assert_eq!(project_dirs(&projects, &index), [PathBuf::from(r"C:\work\app")]);
        }
        #[cfg(unix)]
        {
            let index = json!({"projects": {"/home/alice/app": {}, "relative/p": {}}});
            assert_eq!(project_dirs(&projects, &index), [PathBuf::from("/home/alice/app")]);
        }
    }

    #[test]
    fn parses_every_format() {
        let jsonc = "{\n // comment\n \"a\": \"http://x\", /* block */ \"b\": [1, 2,],\n \"s\": \"q\\\"//,}\",\n}";
        assert_eq!(parse(Format::Jsonc, jsonc), Some(json!({"a": "http://x", "b": [1, 2], "s": "q\"//,}"})));
        assert_eq!(parse(Format::Json, "\u{feff}{\"x\": true}"), Some(json!({"x": true})));
        assert_eq!(
            parse(Format::Toml, "sandbox_mode = \"danger-full-access\"\n[mcp_servers.fs]\ncommand = \"npx\"\n"),
            Some(json!({"sandbox_mode": "danger-full-access", "mcp_servers": {"fs": {"command": "npx"}}}))
        );
        assert_eq!(
            parse(Format::Yaml, "GOOSE_MODE: auto\nextensions:\n  dev:\n    cmd: uvx\n    args: [pkg]\n    enabled: true\n"),
            Some(json!({"GOOSE_MODE": "auto", "extensions": {"dev": {"cmd": "uvx", "args": ["pkg"], "enabled": true}}}))
        );
        assert_eq!(parse(Format::Json, "  "), Some(json!({})));
        assert_eq!(parse(Format::Json, "{bad"), None);
    }

    #[test]
    fn gets_dotted_and_wildcard_keys() {
        let v = json!({"chat.tools.autoApprove": true, "projects": {"/a": {"mcpServers": {"x": 1}}, "/b": {}}, "p": {"q": 2}});
        assert_eq!(get_all(&v, "chat.tools.autoApprove"), [&json!(true)]);
        assert_eq!(get_all(&v, "projects.*.mcpServers"), [&json!({"x": 1})]);
        assert_eq!(get_all(&v, "p.q"), [&json!(2)]);
        assert!(get_all(&v, "p.z").is_empty());
    }

    #[test]
    fn versions_compare_numerically() {
        assert_eq!(version_cmp("2.10.0", "2.9.1"), std::cmp::Ordering::Greater);
        assert_eq!(version_cmp("1.0.0", "1.0.0"), std::cmp::Ordering::Equal);
    }

    #[test]
    fn finds_scripts_in_skill_folders() {
        let dir = std::env::temp_dir().join(format!("khandaq-ai-skill-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("scripts")).unwrap();
        std::fs::create_dir_all(dir.join("node_modules/x")).unwrap();
        std::fs::write(dir.join("SKILL.md"), "# skill").unwrap();
        std::fs::write(dir.join("scripts/run.PS1"), "").unwrap();
        std::fs::write(dir.join("node_modules/x/i.js"), "").unwrap();
        let exts: Vec<String> = ["ps1", "js"].iter().map(|s| s.to_string()).collect();
        assert_eq!(scripts(&dir, &exts), ["scripts/run.PS1"]);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
