//! The diagnostics bundle: one zip a support engineer can read without
//! remote access. Built by `khandaq-agent diag --out FILE` (reads the data
//! folder directly, so it works while the agent is down; needs an
//! administrator or root to read everything) and by the agent itself for the
//! `collect_diagnostics` request (administrators only), which the app's
//! Settings → "Collect diagnostics" and `khandaq diag` use.
//!
//! Contents (`manifest.json` lists every file and what could not be read):
//!
//! - `manifest.json`: bundle schema, product version, OS, host name, data and
//!   config paths, `khandaq.db` schema version (file and build), size and
//!   row counts per table.
//! - `config/agent.toml`: the config file with secrets replaced (webhook
//!   `authorization`, licence `key`, fleet `enroll_token`, proxy and webhook
//!   credentials and URL paths).
//! - `state/latest.json` (the latest report), `state/updates.json`,
//!   `state/updates-state.json`, `state/update-runs.json`. Never the licence
//!   key or the licence ledger.
//! - `logs/`: the newest [`LOG_FILES`] daily logs (each cut to its last
//!   [`LOG_TAIL`] bytes) and every crash record, with tokens redacted.
//! - `system/service.txt` and `system/acl.txt`: service configuration and
//!   state, and the data folder's permissions, as the OS tools print them.
//! - `system/status.json`: the running agent's `status` answer, when it runs.
//!
//! Host names, user names and paths stay in: support needs them. Tell users
//! so before they send a bundle.

use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

use rusqlite::{Connection, OpenFlags};
use serde_json::{Value, json};

use crate::paths::Paths;

/// Version of the bundle layout, in `manifest.json`.
pub const SCHEMA: &str = "khandaq.diagnostics/1";
/// Daily logs included, newest first.
pub const LOG_FILES: usize = 3;
/// Bytes kept from the end of each log.
pub const LOG_TAIL: u64 = 4 * 1024 * 1024;

/// State files copied as they are (all JSON without secrets).
const STATE_FILES: &[&str] = &["latest.json", "updates.json", "updates-state.json", "update-runs.json"];

/// A file name for a bundle made now: `AlKhandaq-diag-<host>-<UTC time>.zip`.
pub fn file_name() -> String {
    let host: String = hostname().chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-').collect();
    format!("AlKhandaq-diag-{host}-{}.zip", khandaq_time::UtcTimestamp::now().strftime("%Y%m%dT%H%M%SZ"))
}

/// Builds the bundle. `live`: the running agent's status, if known.
pub fn collect(paths: &Paths, config_path: &Path, live: Option<Value>) -> io::Result<Vec<u8>> {
    let mut zip = zip::ZipWriter::new(io::Cursor::new(Vec::new()));
    let opts = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
    let files = std::cell::RefCell::new(Vec::<String>::new());
    let mut problems: Vec<String> = Vec::new();
    let add = |zip: &mut zip::ZipWriter<io::Cursor<Vec<u8>>>, name: &str, bytes: &[u8]| -> io::Result<()> {
        zip.start_file(name, opts).map_err(io::Error::other)?;
        zip.write_all(bytes)?;
        files.borrow_mut().push(name.to_owned());
        Ok(())
    };

    // Config, redacted.
    match std::fs::read_to_string(config_path) {
        Ok(text) => add(&mut zip, "config/agent.toml", redact_config(&text).as_bytes())?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => problems.push(format!("no config file at {} (defaults)", config_path.display())),
        Err(e) => problems.push(format!("config {}: {e}", config_path.display())),
    }

    // State.
    let state = paths.state_dir();
    for name in STATE_FILES {
        match std::fs::read(state.join(name)) {
            Ok(bytes) => add(&mut zip, &format!("state/{name}"), &bytes)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => problems.push(format!("state/{name}: {e}")),
        }
    }

    // Logs and crash records.
    let log_dir = paths.logs();
    match std::fs::read_dir(&log_dir) {
        Ok(entries) => {
            let mut names: Vec<String> = entries.flatten().filter_map(|e| e.file_name().into_string().ok()).collect();
            names.sort();
            let logs: Vec<&String> =
                names.iter().filter(|n| n.starts_with("agent.") && n.ends_with(".log")).rev().take(LOG_FILES).collect();
            let crashes = names.iter().filter(|n| n.starts_with(crate::crash::PREFIX) && n.ends_with(".txt"));
            for name in logs.into_iter().chain(crashes) {
                match tail(&log_dir.join(name), LOG_TAIL) {
                    Ok(text) => add(&mut zip, &format!("logs/{name}"), redact_text(&text).as_bytes())?,
                    Err(e) => problems.push(format!("logs/{name}: {e}")),
                }
            }
        }
        Err(e) => problems.push(format!("log folder {}: {e}", log_dir.display())),
    }

    // System state.
    let (service, acl) = system_state(paths);
    add(&mut zip, "system/service.txt", service.as_bytes())?;
    add(&mut zip, "system/acl.txt", acl.as_bytes())?;
    if let Some(status) = &live {
        add(&mut zip, "system/status.json", serde_json::to_string_pretty(status).unwrap_or_default().as_bytes())?;
    } else {
        problems.push("the agent did not answer status (not running, or not reachable)".into());
    }

    let manifest = json!({
        "schema": SCHEMA,
        "generated_at": khandaq_time::UtcTimestamp::now(),
        "product_version": env!("CARGO_PKG_VERSION"),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "platform": khandaq_core::PlatformInfo::detect(),
        "hostname": hostname(),
        "elevated": khandaq_core::platform::is_elevated(),
        "data_dir": paths.root(),
        "config_path": config_path,
        "database": database(&paths.db()),
        "files": files.borrow().clone(),
        "problems": problems,
    });
    add(&mut zip, "manifest.json", serde_json::to_string_pretty(&manifest).unwrap_or_default().as_bytes())?;
    Ok(zip.finish().map_err(io::Error::other)?.into_inner())
}

/// `khandaq.db` facts, read-only: never migrates or locks for long.
fn database(path: &Path) -> Value {
    let size = std::fs::metadata(path).map(|m| m.len()).ok();
    let conn = match Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX) {
        Ok(c) => c,
        Err(e) => return json!({"path": path, "size_bytes": size, "error": e.to_string()}),
    };
    let _ = conn.busy_timeout(std::time::Duration::from_secs(2));
    let version = crate::db::version(&conn).ok();
    let auto_vacuum: Option<i64> = conn.query_row("PRAGMA auto_vacuum", [], |r| r.get(0)).ok();
    let tables: Vec<String> = conn
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
        .and_then(|mut s| s.query_map([], |r| r.get(0))?.collect())
        .unwrap_or_default();
    let mut rows = serde_json::Map::new();
    for t in tables {
        let n: Option<i64> = conn.query_row(&format!("SELECT count(*) FROM \"{t}\""), [], |r| r.get(0)).ok();
        rows.insert(t, json!(n));
    }
    json!({
        "path": path,
        "size_bytes": size,
        "used_bytes": crate::db::used_bytes(&conn).ok(),
        "schema_version": version,
        "build_schema_version": crate::db::VERSION,
        "auto_vacuum": auto_vacuum,
        "rows": rows,
    })
}

/// The last `max` bytes of a file, from the start of a line.
fn tail(path: &Path, max: u64) -> io::Result<String> {
    let mut f = std::fs::File::open(path)?;
    let len = f.metadata()?.len();
    let mut cut = false;
    if len > max {
        f.seek(SeekFrom::Start(len - max))?;
        cut = true;
    }
    let mut bytes = Vec::new();
    f.read_to_end(&mut bytes)?;
    let mut text = String::from_utf8_lossy(&bytes).into_owned();
    if cut && let Some(nl) = text.find('\n') {
        text = format!("[... first {} bytes left out ...]\n{}", len - max + nl as u64 + 1, &text[nl + 1..]);
    }
    Ok(text)
}

/// Substrings that make a config key's value a secret (`webhook_secret`,
/// `api_token`, `nvd_api_key`, `client_secret`, `authorization`, ...).
const SECRET_KEY_PARTS: &[&str] = &["secret", "token", "key", "password", "authorization"];

fn is_secret_key(key: &str) -> bool {
    let key = key.trim().trim_matches(['"', '\'']).to_ascii_lowercase();
    SECRET_KEY_PARTS.iter().any(|p| key.contains(p))
}

const REDACTED: &str = "<redacted>";

/// `agent.toml` with secrets replaced. A file that parses is redacted as
/// TOML, recursively: every value under a secret-looking key (at any depth,
/// in inline tables and arrays too), every URL, and header-like strings
/// ("Authorization: Bearer x") anywhere. Comments are dropped. A file that
/// does not parse (often the thing being diagnosed) is redacted line by
/// line instead, keeping everything else as it is.
pub fn redact_config(text: &str) -> String {
    match text.parse::<toml::Table>() {
        Ok(mut table) => {
            redact_table(&mut table);
            let mut out = String::from("# Parsed and redacted by Al-Khandaq diagnostics; comments left out.\n");
            write_table(&mut out, &mut Vec::new(), &table);
            out
        }
        Err(_) => redact_config_lines(text),
    }
}

fn redact_table(t: &mut toml::Table) {
    for (k, item) in t.iter_mut() {
        if is_secret_key(k) {
            *item = toml::Value::String(REDACTED.into());
        } else {
            redact_value(item);
        }
    }
}

/// Redacts `v` in place; values under secret keys become `"<redacted>"`.
fn redact_value(v: &mut toml::Value) {
    match v {
        toml::Value::Table(t) => redact_table(t),
        toml::Value::Array(items) => items.iter_mut().for_each(redact_value),
        toml::Value::String(s) => *s = redact_string(s),
        _ => {}
    }
}

/// A string value: URLs keep scheme and host; `Name: value` headers with a
/// secret-looking name lose the value; known token prefixes are replaced.
fn redact_string(s: &str) -> String {
    if s.contains("://") {
        return redact_url(s.trim());
    }
    if let Some((name, _)) = s.split_once(':')
        && !name.trim().contains(char::is_whitespace)
        && is_secret_key(name)
    {
        return format!("{}: {REDACTED}", name.trim());
    }
    redact_text(s)
}

fn key(k: &str) -> String {
    let bare = !k.is_empty() && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    if bare { k.to_owned() } else { quoted(k) }
}

/// A TOML basic string (JSON string escapes are valid TOML escapes).
fn quoted(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| format!("\"{REDACTED}\""))
}

fn inline(v: &toml::Value) -> String {
    match v {
        toml::Value::String(s) => quoted(s),
        toml::Value::Integer(i) => i.to_string(),
        toml::Value::Float(f) if f.is_nan() => "nan".into(),
        toml::Value::Float(f) if f.is_infinite() => if *f > 0.0 { "inf" } else { "-inf" }.into(),
        toml::Value::Float(f) => format!("{f:?}"),
        toml::Value::Boolean(b) => b.to_string(),
        toml::Value::Datetime(d) => d.to_string(),
        toml::Value::Array(a) => format!("[{}]", a.iter().map(inline).collect::<Vec<_>>().join(", ")),
        toml::Value::Table(t) => {
            format!("{{ {} }}", t.iter().map(|(k, v)| format!("{} = {}", key(k), inline(v))).collect::<Vec<_>>().join(", "))
        }
    }
}

fn is_table_array(v: &toml::Value) -> bool {
    matches!(v, toml::Value::Array(a) if !a.is_empty() && a.iter().all(toml::Value::is_table))
}

/// Writes `t` under the header path `path`: plain values first, then
/// sub-tables and arrays of tables as their own sections.
fn write_table(out: &mut String, path: &mut Vec<String>, t: &toml::Table) {
    for (k, v) in t {
        if !v.is_table() && !is_table_array(v) {
            out.push_str(&format!("{} = {}\n", key(k), inline(v)));
        }
    }
    for (k, v) in t {
        path.push(key(k));
        match v {
            toml::Value::Table(sub) => {
                out.push_str(&format!("\n[{}]\n", path.join(".")));
                write_table(out, path, sub);
            }
            toml::Value::Array(items) if is_table_array(v) => {
                for item in items {
                    out.push_str(&format!("\n[[{}]]\n", path.join(".")));
                    if let toml::Value::Table(sub) = item {
                        write_table(out, path, sub);
                    }
                }
            }
            _ => {}
        }
        path.pop();
    }
}

/// Line-mode fallback for a file that does not parse: `key = value` lines
/// with a secret-looking key lose the value, URL values keep only scheme and
/// host, inline tables or arrays holding a URL or secret are dropped, and
/// known token prefixes are replaced everywhere.
fn redact_config_lines(text: &str) -> String {
    let mut out = String::new();
    for line in text.lines() {
        let trimmed = line.trim_start();
        let redacted = match trimmed.split_once('=') {
            Some((k, v)) if !trimmed.starts_with('#') => {
                let indent = &line[..line.len() - trimmed.len()];
                let value = v.trim().trim_matches(['"', '\'']);
                let compound = value.starts_with('{') || value.starts_with('[');
                if is_secret_key(k) {
                    Some(format!("{indent}{} = \"{REDACTED}\"", k.trim()))
                } else if !compound && value.contains("://") {
                    Some(format!("{indent}{} = \"{}\"", k.trim(), redact_url(value)))
                } else if compound && (value.contains("://") || is_secret_key(value)) {
                    Some(format!("{indent}{} = \"{REDACTED}\"", k.trim()))
                } else {
                    None
                }
            }
            _ => None,
        };
        out.push_str(&redacted.unwrap_or_else(|| redact_text(line)));
        out.push('\n');
    }
    out
}

/// Keeps scheme, host and port; drops credentials, path and query (webhook
/// URLs often carry their secret in the path).
pub fn redact_url(url: &str) -> String {
    let Some(scheme_end) = url.find("://") else { return "<redacted>".into() };
    let rest = &url[scheme_end + 3..];
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = authority.rsplit('@').next().unwrap_or("");
    let more = if rest.len() > authority.len() { "/<redacted>" } else { "" };
    let creds = if authority.contains('@') { "***@" } else { "" };
    format!("{}://{creds}{host}{more}", &url[..scheme_end])
}

/// Prefixes after which a log line carries a secret up to the next space or quote.
const SECRET_PREFIXES: &[&str] = &["KQL1.", "KQS1.", "kqe_", "Bearer ", "Basic "];

/// Log text with licence keys, enrolment tokens and auth headers replaced.
pub fn redact_text(text: &str) -> String {
    let mut out = text.to_owned();
    for prefix in SECRET_PREFIXES {
        let mut result = String::with_capacity(out.len());
        let mut rest = out.as_str();
        while let Some(at) = rest.find(prefix) {
            result.push_str(&rest[..at + prefix.len()]);
            rest = &rest[at + prefix.len()..];
            let end = rest.find(|c: char| c.is_whitespace() || c == '"' || c == '\'' || c == ',').unwrap_or(rest.len());
            if end > 0 {
                result.push_str("<redacted>");
            }
            rest = &rest[end..];
        }
        result.push_str(rest);
        out = result;
    }
    out
}

fn hostname() -> String {
    khandaq_core::document::hostname()
}

/// Runs a read-only OS tool and returns what it printed, or why it could not run.
fn tool(program: &str, args: &[&str]) -> String {
    let shown = format!("$ {program} {}\n", args.join(" "));
    match std::process::Command::new(program).args(args).output() {
        Ok(o) => format!(
            "{shown}{}{}(exit {})\n\n",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr),
            o.status.code().map_or("signal".into(), |c| c.to_string())
        ),
        Err(e) => format!("{shown}could not run: {e}\n\n"),
    }
}

/// Service configuration and state, and the data folder's permissions.
fn system_state(paths: &Paths) -> (String, String) {
    let root = paths.root().display().to_string();
    #[cfg(windows)]
    {
        let sys = |exe: &str| -> std::path::PathBuf {
            std::path::PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into())).join("System32").join(exe)
        };
        let sc = sys("sc.exe").display().to_string();
        let icacls = sys("icacls.exe").display().to_string();
        let service = [tool(&sc, &["query", "Khandaq"]), tool(&sc, &["qc", "Khandaq"]), tool(&sc, &["qfailure", "Khandaq"])].concat();
        let mut acl = tool(&icacls, &[&root]);
        for sub in ["state", "logs"] {
            acl.push_str(&tool(&icacls, &[&Path::new(&root).join(sub).display().to_string()]));
        }
        (service, acl)
    }
    #[cfg(target_os = "macos")]
    {
        // launchd's view of the job, its plist, and BSD stat's format flag.
        let service = [
            tool("/bin/launchctl", &["print", &format!("system/{}", crate::service::LABEL)]),
            tool("/bin/cat", &["/Library/LaunchDaemons/org.alkhandaq.agent.plist"]),
        ]
        .concat();
        let dirs = [root.clone(), format!("{root}/state"), paths.logs().display().to_string(), paths.cache().display().to_string()];
        let mut args = vec!["-f", "%Sp %Su:%Sg %N"];
        args.extend(dirs.iter().map(String::as_str));
        (service, tool("/usr/bin/stat", &args))
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let service =
            [tool("systemctl", &["status", "khandaq", "--no-pager"]), tool("systemctl", &["cat", "khandaq", "--no-pager"])].concat();
        let dirs = [root.clone(), format!("{root}/state"), paths.logs().display().to_string(), paths.cache().display().to_string()];
        let mut args = vec!["-c", "%A %U:%G %n"];
        args.extend(dirs.iter().map(String::as_str));
        (service, tool("stat", &args))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_secrets_are_replaced_and_the_rest_kept() {
        let text = "# my config\n[webhook]\nurl = \"https://hooks.example.com/services/T0/B0/secretpath?x=1\"\nauthorization = \"Bearer abc\"\n\n[licence]\nkey = \"KQL1.aaa.bbb\"\n[network]\nproxy = \"http://user:pw@proxy.corp:3128\"\n[retention]\nhistory_days = 30\nbroken line\n";
        let out = redact_config(text);
        assert!(!out.contains("secretpath") && !out.contains("abc") && !out.contains("KQL1.aaa") && !out.contains("pw@"), "{out}");
        assert!(out.contains("url = \"https://hooks.example.com/<redacted>\""), "{out}");
        assert!(out.contains("proxy = \"http://***@proxy.corp:3128\""), "{out}");
        assert!(out.contains("history_days = 30") && out.contains("broken line") && out.contains("# my config"));
    }

    #[test]
    fn parsed_config_is_redacted_recursively() {
        let text = r#"
# comment with KQL1.secret
history_days = 30
[webhook]
url = "https://hooks.example.com/services/T0/B0/secretpath"
webhook_secret = "ws1"
headers = ["Authorization: Bearer hdr1", "X-Api-Token: hdr2", "Accept: json"]
extra = { url = "https://x.example/p/q1", authorization = "Bearer inl1", name = "ok" }
[fleet]
api_token = "at1"
client_secret = "cs1"
[licence]
key = "KQL1.aaa.bbb"
[[siem.targets]]
host = "siem.corp"
password = "pw1"
note = """multi
line"""
"#;
        let out = redact_config(text);
        for leaked in ["secretpath", "ws1", "hdr1", "hdr2", "q1", "inl1", "at1", "cs1", "KQL1.aaa", "pw1", "KQL1.secret"] {
            assert!(!out.contains(leaked), "{leaked} leaked:\n{out}");
        }
        assert!(out.contains("history_days = 30") && out.contains("\"Accept: json\"") && out.contains("name = \"ok\""), "{out}");
        assert!(out.contains("url = \"https://hooks.example.com/<redacted>\"") && out.contains("[[siem.targets]]"), "{out}");
        // Still valid TOML of the same shape.
        let back: toml::Table = out.parse().unwrap();
        assert_eq!(back["siem"]["targets"][0]["host"].as_str(), Some("siem.corp"));
        assert_eq!(back["siem"]["targets"][0]["note"].as_str(), Some("multi\nline"));
        assert_eq!(back["fleet"]["api_token"].as_str(), Some("<redacted>"));
    }

    #[test]
    fn unparsable_config_falls_back_to_substring_lines() {
        let text = "broken [\nwebhook_secret = \"ws1\"\nextra = { authorization = \"Bearer inl1\" }\nendpoint = \"https://a.example/p/q1\"\nlog = \"Bearer tok9\"\nhistory_days = 30\n";
        let out = redact_config(text);
        for leaked in ["ws1", "inl1", "q1", "tok9"] {
            assert!(!out.contains(leaked), "{leaked} leaked:\n{out}");
        }
        assert!(out.contains("history_days = 30") && out.contains("broken ["), "{out}");
    }

    #[test]
    fn log_tokens_are_replaced() {
        let line = "installed licence KQL1.eyJh.sig for x; header Bearer tok123, enroll kqe_abcd\n";
        let out = redact_text(line);
        assert_eq!(out, "installed licence KQL1.<redacted> for x; header Bearer <redacted>, enroll kqe_<redacted>\n");
    }

    #[test]
    fn tail_starts_at_a_line() {
        let path = std::env::temp_dir().join(format!("khandaq-tail-{}.log", std::process::id()));
        std::fs::write(&path, "first line\nsecond line\nthird\n").unwrap();
        let t = tail(&path, 12).unwrap();
        assert!(t.ends_with("third\n") && t.starts_with("[... first"), "{t}");
        assert_eq!(tail(&path, 1000).unwrap(), "first line\nsecond line\nthird\n");
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn a_bundle_from_a_data_folder() {
        let root = std::env::temp_dir().join(format!("khandaq-diag-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let paths = Paths::new(root.clone());
        paths.prepare(false).unwrap();
        crate::store::Store::open(&paths.db()).unwrap();
        std::fs::write(paths.state_dir().join("latest.json"), "{\"score\":1}").unwrap();
        std::fs::write(paths.state_dir().join("licence.key"), "KQL1.secret").unwrap();
        std::fs::write(paths.logs().join("agent.2026-11-04.log"), "hello KQL1.secret\n").unwrap();
        let config = root.join("agent.toml");
        std::fs::write(&config, "[licence]\nkey = \"KQL1.secret\"\n").unwrap();

        let bytes = collect(&paths, &config, Some(json!({"agent_version": "x"}))).unwrap();
        let mut zip = zip::ZipArchive::new(io::Cursor::new(bytes)).unwrap();
        let names: Vec<String> = zip.file_names().filter_map(|n| n.ok().map(|n| n.into_owned())).collect();
        for want in [
            "manifest.json",
            "config/agent.toml",
            "state/latest.json",
            "logs/agent.2026-11-04.log",
            "system/service.txt",
            "system/acl.txt",
            "system/status.json",
        ] {
            assert!(names.iter().any(|n| n == want), "{want} missing from {names:?}");
        }
        assert!(!names.iter().any(|n| n.contains("licence")), "{names:?}");
        let mut all = String::new();
        for i in 0..zip.len() {
            zip.by_index(i).unwrap().read_to_string(&mut all).unwrap();
        }
        assert!(!all.contains("KQL1.secret"), "a secret leaked");
        let mut manifest = String::new();
        zip.by_name("manifest.json").unwrap().read_to_string(&mut manifest).unwrap();
        let m: Value = serde_json::from_str(&manifest).unwrap();
        assert_eq!(m["schema"], SCHEMA);
        assert_eq!(m["database"]["schema_version"], crate::db::VERSION);
        assert!(m["database"]["rows"]["audit_log"].is_number());
        let _ = std::fs::remove_dir_all(&root);
    }
}
