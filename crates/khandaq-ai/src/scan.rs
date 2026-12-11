//! Reading the machine: user homes, installed tools, config files parsed to
//! JSON values, skill folders. Everything here only reads; the decisions are
//! in the check modules and work on what this returns.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;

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

/// A parsed config file.
#[derive(Debug, Clone)]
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
                parse(if projects.index.ends_with(".toml") { Format::Toml } else { Format::Json }, &fs::read_to_string(&index).ok()?)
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
            for dir in dirs.iter().filter(|d| d.is_absolute() && d.is_dir()) {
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
    let Ok(meta) = fs::metadata(&path) else { return };
    if !meta.is_file() || meta.len() > MAX_CONFIG || docs.iter().any(|d| d.path == path && d.tool == tool.id) {
        return;
    }
    match fs::read_to_string(&path).ok().and_then(|t| parse(file.format, &t)) {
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
