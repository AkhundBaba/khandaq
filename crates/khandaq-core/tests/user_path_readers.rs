//! Guard: the modules that read users' folders as SYSTEM/root go through
//! `safe::userfile` (`kind`, `list`, `file_modified`, `read_text`,
//! `open_checked`, `dir_checked`) or the storage walker, never through calls
//! that follow a link at the last name or (on Windows) partway along the path.
//!
//! A path call these modules still need on a machine-wide path only admins can
//! write (`C:\Users` itself, `/home`, `/etc/passwd`) or on Unix where the rule
//! allows it (see `userfile.rs`) carries `path-ok:` and the reason, on the line
//! or the line above. Test modules are not checked.

use std::path::Path;

/// Every module that lists, probes or reads per-user paths.
const MODULES: &[&str] = &[
    "khandaq-ai/src/catalogue.rs",
    "khandaq-ai/src/models.rs",
    "khandaq-ai/src/rules.rs",
    "khandaq-ai/src/scan.rs",
    "khandaq-ai/src/storage.rs",
    "khandaq-ai/src/triage.rs",
    "khandaq-av/src/behaviour/canary.rs",
    "khandaq-av/src/locations.rs",
    "khandaq-os/src/backup.rs",
    "khandaq-os/src/persistence.rs",
    "khandaq-os/src/sshkeys.rs",
    "khandaq-os/src/startup_items/windows.rs",
    "khandaq-os/src/storage/dev.rs",
    "khandaq-os/src/storage/dumps.rs",
    "khandaq-remote/src/sessions.rs",
    "khandaq-remote/src/win.rs",
    "khandaq-software/src/devtools.rs",
    "khandaq-software/src/extensions.rs",
    "khandaq-software/src/notifications.rs",
    "khandaq-software/src/safebrowsing.rs",
];

/// Calls that resolve a path and follow links on the way.
const BANNED: &[&str] = &[
    "read_dir(",
    ".exists()",
    ".is_dir()",
    ".is_file()",
    "fs::metadata(",
    "symlink_metadata(",
    "fs::read(",
    "fs::read_to_string(",
    "File::open(",
    "try_exists(",
];

/// Hits in the non-test part of `src`, as `line: text`.
fn hits(src: &str) -> Vec<String> {
    let lines: Vec<&str> = src.lines().collect();
    let end = lines.windows(2).position(|w| w[0].trim() == "#[cfg(test)]" && w[1].contains("mod ")).unwrap_or(lines.len());
    let mut out = Vec::new();
    for (i, line) in lines[..end].iter().enumerate() {
        let code = line.split("//").next().unwrap_or("");
        // A listing entry's own type (`m.is_dir()`, `file_type()`) is no path call.
        let entry = ["m.is_dir()", "m.is_file()", "file_type()"].iter().any(|e| code.contains(e)) && !code.contains("read_dir(");
        let banned = BANNED.iter().any(|b| code.contains(b)) && !entry;
        let ok = line.contains("path-ok:") || (i > 0 && lines[i - 1].contains("path-ok:"));
        if banned && !ok {
            out.push(format!("{}: {}", i + 1, line.trim()));
        }
    }
    out
}

#[test]
fn per_user_readers_never_resolve_paths_themselves() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut bad = Vec::new();
    for m in MODULES {
        let src = std::fs::read_to_string(crates.join(m)).unwrap_or_else(|e| panic!("{m}: {e}"));
        bad.extend(hits(&src).into_iter().map(|h| format!("{m}:{h}")));
    }
    assert!(
        bad.is_empty(),
        "path-based reads in per-user modules (use safe::userfile::{{kind, list, file_modified, read_text}}, or mark a machine-wide path with `path-ok:` and why):\n{}",
        bad.join("\n")
    );
}

#[test]
fn the_guard_sees_path_calls() {
    assert_eq!(hits("fn a() { let _ = std::fs::read_dir(p); }").len(), 1);
    assert_eq!(hits("fn a() { p.join(x).is_dir(); }").len(), 1);
    assert!(hits("fn a() { e.file_type().is_ok_and(|t| t.is_dir()); }").is_empty());
    assert!(hits("// path-ok: /etc is root's\nfn a() { std::fs::read_to_string(\"/etc/passwd\"); }").is_empty());
    assert!(hits("fn a() {}\n#[cfg(test)]\nmod tests { fn b() { p.exists(); } }").is_empty());
}
