//! Reading the machine: user homes, installed tools, config files parsed to
//! JSON values, skill folders. Everything here only reads; the decisions are
//! in the check modules and work on what this returns.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

use crate::catalogue::{self, Catalogue, ConfigFile, Env, Format, Os, Tool, applies, existing, expand, is_user_path};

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

fn env_for(user: &User) -> Env {
    Env {
        os: Os::CURRENT,
        home: user.home.clone(),
        program_files: std::env::var_os("ProgramFiles").map(PathBuf::from),
        program_data: std::env::var_os("ProgramData").map(PathBuf::from),
    }
}

/// Whether a catalogue path belongs to this pseudo-user's pass (per-user paths
/// for real users, machine-wide paths for [`SYSTEM`]).
fn mine(path: &str, user: &User) -> bool {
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

/// Version string from a catalogue `version` spec.
fn read_version(spec: &str, path: &Path, glob: Option<&str>) -> Option<String> {
    if let Some(key) = spec.strip_prefix("json:") {
        let v: Value = serde_json::from_str(fs::read_to_string(path).ok()?.trim_start_matches('\u{feff}')).ok()?;
        return v.get(key)?.as_str().map(str::to_string);
    }
    match spec {
        "glob" => glob.map(str::to_string),
        "newest_child" => {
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
        for tool in &cat.tools {
            let mut found: Option<Found> = None;
            for loc in tool.install.iter().filter(|l| applies(&l.os, env.os) && mine(&l.path, user)) {
                let Some(p) = expand(&loc.path, &env) else { continue };
                for (path, glob) in existing(&p) {
                    let version = loc.version.as_deref().and_then(|s| read_version(s, &path, glob.as_deref()));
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
    keys
}

/// Opens a config file without crossing a privilege boundary. The agent runs
/// as root or SYSTEM, and project folders come from a user's own config, so a
/// user could point it at (or link to) someone else's file.
///
/// A user's file is read only when the file actually opened (after any links,
/// so dotfile managers keep working) is a regular file owned by that user: a
/// link or hard link to another user's or root's file has the wrong owner.
/// Machine-wide files must be reached without any link and belong to root or
/// an administrator.
#[cfg(windows)]
fn open_checked(path: &Path, home: Option<&Path>) -> Option<fs::File> {
    use khandaq_core::safe::windows as w;
    // FILE_READ_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL, and the last two alone.
    const READ: u32 = 0x0001 | 0x0080 | 0x0002_0000;
    const META: u32 = 0x0080 | 0x0002_0000;
    let path = PathBuf::from(path.to_string_lossy().replace('/', "\\"));
    let Some(home) = home else {
        let f = w::open_no_follow(&path, READ).ok()?;
        w::verify_file(&f, &path).ok()?;
        return w::owner_sid(&f).is_ok_and(|o| w::is_admin_sid(&o)).then_some(f);
    };
    let f = fs::File::open(&path).ok()?;
    if !f.metadata().ok()?.is_file() {
        return None;
    }
    // The profile folder belongs to SYSTEM; NTUSER.DAT is created owned by the user.
    let user = w::open_no_follow(&home.join("NTUSER.DAT"), META).and_then(|n| w::owner_sid(&n)).ok()?;
    w::owner_sid(&f).is_ok_and(|o| o == user).then_some(f)
}

/// Unix: as on Windows. Opened non-blocking so a link to a FIFO cannot hang
/// the scan; the checks run on the open file, so nothing can be swapped in
/// between check and read.
#[cfg(unix)]
fn open_checked(path: &Path, home: Option<&Path>) -> Option<fs::File> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    #[cfg(target_os = "linux")]
    const O_NONBLOCK: i32 = 0o4000;
    #[cfg(not(target_os = "linux"))]
    const O_NONBLOCK: i32 = 0x0004;
    let owner = match home {
        Some(h) => fs::metadata(h).ok()?.uid(),
        None => {
            let m = fs::symlink_metadata(path).ok()?;
            let links = path.ancestors().any(|a| fs::symlink_metadata(a).is_ok_and(|m| m.file_type().is_symlink() && m.uid() != 0));
            if !m.file_type().is_file() || links {
                return None;
            }
            0
        }
    };
    let f = fs::OpenOptions::new().read(true).custom_flags(O_NONBLOCK).open(path).ok()?;
    let m = f.metadata().ok()?;
    (m.is_file() && m.uid() == owner).then_some(f)
}

/// Text of a config file that [`open_checked`] allows: `None` when it is
/// missing, not allowed or too big, `Some(None)` when it could not be read.
fn read_checked(path: &Path, home: Option<&Path>) -> Option<Option<String>> {
    let mut f = open_checked(path, home)?;
    if f.metadata().ok()?.len() > MAX_CONFIG {
        return None;
    }
    let mut text = String::new();
    Some(f.read_to_string(&mut text).ok().map(|_| text))
}

/// Every config file of every tool that exists, parsed, and the paths that did not parse.
pub fn docs(cat: &Catalogue, users: &[User]) -> (Vec<Doc>, Vec<(String, String, PathBuf)>) {
    let mut docs = Vec::new();
    let mut unreadable = Vec::new();
    for user in users {
        let env = env_for(user);
        for tool in &cat.tools {
            for file in tool.config.iter().filter(|f| applies(&f.os, env.os) && mine(&f.path, user)) {
                if let Some(path) = expand(&file.path, &env) {
                    read_doc(tool, user, file, path, None, &mut docs, &mut unreadable);
                }
            }
            let Some(projects) = &tool.projects else { continue };
            let Some(index) = expand(&projects.index, &env).filter(|_| mine(&projects.index, user)) else { continue };
            let Some(v) = docs.iter().find(|d| d.path == index && d.project.is_none()).map(|d| d.value.clone()).or_else(|| {
                let text = read_checked(&index, user.home.as_deref())??;
                parse(if projects.index.ends_with(".toml") { Format::Toml } else { Format::Json }, &text)
            }) else {
                continue;
            };
            let dirs: Vec<PathBuf> = v
                .get(&projects.key)
                .and_then(Value::as_object)
                .into_iter()
                .flatten()
                .map(|(k, _)| PathBuf::from(k))
                .take(MAX_PROJECTS)
                .collect();
            // Each file is checked in `read_doc`; a folder that is not there simply has no files.
            for dir in dirs.iter().filter(|d| d.is_absolute()) {
                for file in projects.files.iter().filter(|f| applies(&f.os, env.os)) {
                    let path = file.path.split('/').fold(dir.clone(), |p, s| p.join(s));
                    read_doc(tool, user, file, path, Some(dir.clone()), &mut docs, &mut unreadable);
                }
            }
        }
    }
    (docs, unreadable)
}

fn read_doc(
    tool: &Tool,
    user: &User,
    file: &ConfigFile,
    path: PathBuf,
    project: Option<PathBuf>,
    docs: &mut Vec<Doc>,
    unreadable: &mut Vec<(String, String, PathBuf)>,
) {
    if docs.iter().any(|d| d.path == path && d.tool == tool.id) {
        return;
    }
    let Some(text) = read_checked(&path, user.home.as_deref()) else { return };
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
        None => unreadable.push((tool.name.clone(), user.name.clone(), path)),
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
        for tool in &cat.tools {
            for dir in tool.skills.iter().filter(|s| applies(&s.os, env.os) && mine(&s.path, user)) {
                let Some(root) = expand(&dir.path, &env) else { continue };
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
mod tests {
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

    #[test]
    fn reads_only_files_the_listing_user_owns() {
        let home = Scratch::new("home");
        // Windows takes the user from NTUSER.DAT's owner: here, whoever runs the test.
        fs::write(home.0.join("NTUSER.DAT"), b"").unwrap();
        let real = home.0.join("project");
        fs::create_dir(&real).unwrap();
        let body = r#"{"mcpServers": {}}"#;
        fs::write(real.join(".mcp.json"), body).unwrap();
        assert_eq!(read_checked(&real.join(".mcp.json"), Some(&home.0)), Some(Some(body.to_string())));
        assert_eq!(read_checked(&real.join("missing.json"), Some(&home.0)), None);
        // The user's own file through a link (a dotfile manager) is still theirs.
        let link = home.0.join("link");
        link_dir(&real, &link);
        assert_eq!(read_checked(&link.join(".mcp.json"), Some(&home.0)), Some(Some(body.to_string())));
        // A link to a system file the user can name but does not own is refused.
        let sys = home.0.join("sys");
        if !khandaq_core::platform::is_elevated() {
            #[cfg(windows)]
            {
                link_dir(Path::new(&std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into())), &sys);
                assert!(sys.join("win.ini").exists());
                assert_eq!(read_checked(&sys.join("win.ini"), Some(&home.0)), None);
            }
            #[cfg(unix)]
            {
                link_dir(Path::new("/etc"), &sys);
                assert_eq!(read_checked(&sys.join("passwd"), Some(&home.0)), None);
            }
            // Machine-wide files must belong to root or an administrator, not to this user.
            assert_eq!(read_checked(&real.join(".mcp.json"), None), None);
        }
    }

    #[cfg(unix)]
    #[test]
    fn refuses_a_file_owned_by_another_user() {
        // `/` belongs to root: as a home it stands for a user who is not the tester.
        let dir = Scratch::new("other");
        fs::write(dir.0.join(".mcp.json"), b"{}").unwrap();
        if !khandaq_core::platform::is_elevated() {
            assert_eq!(read_checked(&dir.0.join(".mcp.json"), Some(Path::new("/"))), None);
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
