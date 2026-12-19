//! Guard: code that reads users' folders as SYSTEM/root goes through
//! `safe::userfile` (`kind`, `list`, `file_modified`, `read_text`,
//! `open_checked`, `dir_checked`) or the storage walker, never through calls
//! that follow a link at the last name or (on Windows) partway along the path.
//!
//! **Which files:** every source file of the checking crates that names a
//! per-user place ([`MARKERS`]: `homes()`, `AppData`, `"~/`, ...) is checked,
//! so a new per-user module is covered without being listed. A file that
//! names one but is no SYSTEM reader of it, or runs only on Unix where the
//! rule is different, goes in [`SKIPPED`] with the reason.
//!
//! **Allowed calls:** a path call on a machine-wide path only admins can write
//! (`C:\Users` itself, `/home`, `/etc/passwd`), or on Unix where the rule
//! allows it (see `userfile.rs`), carries `path-ok:` and the reason, on the
//! line or the line above. `#[cfg(test)]` modules are not checked.

use std::path::{Path, PathBuf};

/// Crates whose checks run in the SYSTEM/root agent.
const CRATES: &[&str] = &[
    "khandaq-ai",
    "khandaq-av",
    "khandaq-devices",
    "khandaq-network",
    "khandaq-os",
    "khandaq-patch",
    "khandaq-remote",
    "khandaq-software",
];

/// What makes a file a per-user reader.
const MARKERS: &[&str] = &[
    "homes()",
    "scan::users(",
    "users::users(",
    "user_dirs()",
    "owner_of_home",
    "AppData",
    "USERPROFILE",
    "%APPDATA%",
    "\"~/",
    "/Users/",
    "\"/home",
];

/// Files that name a per-user place but are not checked here, and why.
const SKIPPED: &[(&str, &str)] = &[
    // Unix-only readers: links above the last name are followed there by design
    // (see `userfile.rs`); the last-name rule for them is a separate piece of work.
    ("khandaq-av/src/behaviour/sources/linux.rs", "Linux only"),
    ("khandaq-os/src/linux/autostart.rs", "Linux only"),
    ("khandaq-os/src/linux/hardening.rs", "Linux only"),
    ("khandaq-os/src/linux/persistence.rs", "Linux only"),
    ("khandaq-os/src/macos/persistence.rs", "macOS only"),
    ("khandaq-os/src/macos/startup.rs", "macOS only"),
    ("khandaq-remote/src/linux.rs", "Linux only"),
    ("khandaq-software/src/linux/extensions.rs", "Linux only"),
    ("khandaq-software/src/macos/mod.rs", "macOS only"),
    // The antivirus opens what it scans by path below folders `locations.rs`
    // found link-free; its file events name paths and are scanned the same way.
    ("khandaq-av/src/engine.rs", "scans files by path below link-free folders"),
    ("khandaq-av/src/scan.rs", "scans files by path below link-free folders"),
    ("khandaq-av/src/realtime.rs", "file events below link-free folders"),
    ("khandaq-av/src/fanotify.rs", "Linux only, file events"),
    ("khandaq-av/src/persist.rs", "autostart targets named by the registry or Unix autostart files"),
    ("khandaq-av/src/safefs.rs", "the handle-based quarantine itself"),
];

/// Calls that resolve a path and follow links on the way.
const BANNED: &[&str] = &[
    "read_dir(",
    ".exists()",
    "try_exists(",
    "fs::metadata(",
    "symlink_metadata(",
    ".metadata()",
    "fs::read(",
    "fs::read_to_string(",
    "File::open(",
    "File::options(",
    "OpenOptions",
    "canonicalize(",
    "read_link(",
    ".is_dir()",
    ".is_file()",
    // Writes by path follow links too, and as SYSTEM/root that is worse.
    "fs::write(",
    "remove_file(",
    "remove_dir(",
    "remove_dir_all(",
    "fs::rename(",
    "create_dir(",
    "create_dir_all(",
    "File::create(",
];

/// `.is_dir()` / `.is_file()` on a listing entry's own type is no path call,
/// but only when nothing else on the line is.
const ENTRY_TYPE: &[&str] = &["file_type()", "m.is_dir()", "m.is_file()"];

/// Hits outside `#[cfg(test)]` modules of `src`, as `line: text`.
fn hits(src: &str) -> Vec<String> {
    let lines: Vec<&str> = src.lines().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        // A test module: skip to its closing brace, which rustfmt puts on a
        // line of its own at the `mod` line's indent (braces inside string
        // literals would fool counting), then go on checking.
        if line.trim_start().starts_with("#[cfg(") && line.contains("test") && lines.get(i + 1).is_some_and(|n| n.contains("mod ")) {
            let indent = &lines[i + 1][..lines[i + 1].len() - lines[i + 1].trim_start().len()];
            let close = format!("{indent}}}");
            i += 2;
            while i < lines.len() && lines[i].trim_end() != close {
                i += 1;
            }
            i += 1;
            continue;
        }
        let code = line.split("//").next().unwrap_or("");
        let found: Vec<&str> = BANNED.iter().copied().filter(|b| code.contains(b)).collect();
        let only_entry_type = ENTRY_TYPE.iter().any(|e| code.contains(e)) && found.iter().all(|b| *b == ".is_dir()" || *b == ".is_file()");
        let ok = line.contains("path-ok:") || (i > 0 && lines[i - 1].contains("path-ok:"));
        if !found.is_empty() && !only_entry_type && !ok {
            out.push(format!("{}: {}", i + 1, line.trim()));
        }
        i += 1;
    }
    out
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let p = e.path();
        if p.is_dir() {
            rust_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

fn crates_dir() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap()
}

/// Every per-user module (`crate/src/...`, forward slashes) and its source.
fn per_user_modules() -> Vec<(String, String)> {
    let mut files = Vec::new();
    for c in CRATES {
        rust_files(&crates_dir().join(c).join("src"), &mut files);
    }
    let mut out = Vec::new();
    for f in files {
        let name = f.strip_prefix(crates_dir()).unwrap().to_string_lossy().replace('\\', "/");
        let src = std::fs::read_to_string(&f).unwrap();
        if MARKERS.iter().any(|m| src.contains(m)) && !SKIPPED.iter().any(|(s, _)| *s == name) {
            out.push((name, src));
        }
    }
    out.sort();
    out
}

#[test]
fn per_user_readers_never_resolve_paths_themselves() {
    let modules = per_user_modules();
    assert!(modules.len() > 20, "the markers no longer find the per-user modules: {}", modules.len());
    let bad: Vec<String> = modules.iter().flat_map(|(m, src)| hits(src).into_iter().map(move |h| format!("{m}:{h}"))).collect();
    assert!(
        bad.is_empty(),
        "path-based calls in per-user modules (use safe::userfile::{{kind, list, file_modified, read_text}}, \
         or mark a machine-wide path with `path-ok:` and why):\n{}",
        bad.join("\n")
    );
}

#[test]
fn skipped_files_still_exist() {
    for (f, _) in SKIPPED {
        assert!(crates_dir().join(f).is_file(), "{f} is listed as skipped but is gone");
    }
}

#[test]
fn the_guard_sees_path_calls() {
    assert_eq!(hits("fn a() { let _ = std::fs::read_dir(p); }").len(), 1);
    assert_eq!(hits("fn a() { p.join(x).is_dir(); }").len(), 1);
    assert!(hits("fn a() { e.file_type().is_ok_and(|t| t.is_dir()); }").is_empty());
    // An entry-type call does not hide a path call on the same line.
    assert_eq!(hits("fn a() { std::fs::metadata(p).ok()?.file_type().is_dir(); }").len(), 1);
    assert_eq!(hits("fn a() { p.metadata(); p.canonicalize(); }").len(), 1);
    assert_eq!(hits("fn a() { std::fs::OpenOptions::new().read(true).open(p); }").len(), 1);
    assert_eq!(hits("fn a() { std::fs::write(p, b); }").len(), 1);
    assert_eq!(hits("fn a() { std::fs::remove_file(p); }").len(), 1);
    assert!(hits("// path-ok: /etc is root's\nfn a() { std::fs::read_to_string(\"/etc/passwd\"); }").is_empty());
    // Test modules are skipped, and code after one is checked again.
    assert!(hits("fn a() {}\n#[cfg(test)]\nmod tests {\n    fn b() { p.exists(); }\n}").is_empty());
    assert_eq!(hits("#[cfg(test)]\nmod tests {\n    fn b() { p.exists(); }\n}\nfn c() { p.exists(); }").len(), 1);
    // A brace in a string inside the test module does not end it early.
    assert!(hits("#[cfg(test)]\nmod tests {\n    fn b() { let _ = r#\"{\"a\": 1}\"#; }\n    fn c() { p.exists(); }\n}").is_empty());
}
