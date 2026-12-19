//! Every finding the app shows must have text in every language.
//!
//! The check and monitor crates are scanned as source: each `meta.pass(..)` /
//! `fail` / `warn` / `error` / `not_applicable` / `finding` / `event` call and
//! each `Finding::new(..)` must carry a `.key("sum....", &[("arg", ..)])`
//! chained on the same expression (or set on the same variable later in the
//! function), the key must exist in `en.json`, and every `{placeholder}` of
//! the English text must be one of the args passed.
//!
//! Remedies: every check id with a structured remedy must have its sentence
//! (`rem.<id>[.<variant>]`) in `en.json`; Linux checks that give their advice
//! through their summary (`remedies::LINUX_ADVICE`) need `rem.<summary>`.
//!
//! Check titles (`check.<id>`) are tested against the live check list in the
//! agent (`registry.rs`), which knows every check's id and title.
//!
//! Every `check.*`, `sum.*` and `rem.*` string, plural forms included, must be
//! in `ps.json` and `fa-AF.json` and actually translated there.
//!
//! Exceptions are listed in [`EXCEPTIONS`] with the reason.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

const CRATES: &[&str] = &[
    "khandaq-os",
    "khandaq-network",
    "khandaq-hardware",
    "khandaq-software",
    "khandaq-av",
    "khandaq-devices",
    "khandaq-patch",
    "khandaq-remote",
    "khandaq-agent",
    "khandaq-ai",
];

/// Path fragments that are not checked yet, with why.
const SKIPPED_PATHS: &[(&str, &str)] = &[
    // Test-only checks and fixtures.
    ("khandaq-agent/src/e2e_tests.rs", "test fixtures"),
    ("khandaq-agent/src/demo.rs", "demo build only, English by design"),
];

/// `file:line-content-fragment` pairs allowed without a literal key, and why.
/// Keep this short: dynamic text only.
const EXCEPTIONS: &[(&str, &str, &str)] = &[];

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf()
}

fn strings(lang: &str) -> BTreeMap<String, String> {
    let path = root().join("khandaq-app/ui/i18n").join(format!("{lang}.json"));
    serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap()
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            rust_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// The source without `#[cfg(test)]` modules (everything from the first one on;
/// tests sit at the bottom of each file here) and with comments blanked.
fn code_of(text: &str) -> String {
    let cut = text.find("#[cfg(test)]").unwrap_or(text.len());
    let mut out = String::with_capacity(cut);
    for line in text[..cut].lines() {
        let t = line.trim_start();
        if t.starts_with("//") {
            out.push('\n');
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

/// Skips a string literal starting at `i` (`"`, `r"`, `r#"`); returns the index after it.
fn skip_string(b: &[u8], i: usize) -> usize {
    if b[i] == b'r' {
        let mut j = i + 1;
        let mut hashes = 0;
        while b[j] == b'#' {
            hashes += 1;
            j += 1;
        }
        j += 1; // opening quote
        loop {
            if b[j] == b'"' && b[j + 1..].iter().take(hashes).filter(|c| **c == b'#').count() == hashes {
                return j + 1 + hashes;
            }
            j += 1;
        }
    }
    let mut j = i + 1;
    while j < b.len() {
        match b[j] {
            b'\\' => j += 2,
            b'"' => return j + 1,
            _ => j += 1,
        }
    }
    j
}

/// The expression starting at `start` up to the `;` or `,` that ends it, or
/// the bracket that closes around it.
fn expression(code: &str, start: usize) -> &str {
    let b = code.as_bytes();
    let mut depth = 0i32;
    let mut i = start;
    while i < b.len() {
        let c = b[i];
        if c == b'"'
            || (c == b'r'
                && (b[i + 1] == b'"' || (b[i + 1] == b'#' && b[i + 2] == b'"' || b[i + 1] == b'#' && b[i + 2] == b'#'))
                && !b[i - 1].is_ascii_alphanumeric())
        {
            i = skip_string(b, i);
            continue;
        }
        if c == b'\'' && i + 2 < b.len() && b[i + 2] == b'\'' {
            i += 3;
            continue;
        }
        if c == b'\'' && i + 3 < b.len() && b[i + 1] == b'\\' {
            i += 4;
            continue;
        }
        match c {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                depth -= 1;
                if depth < 0 {
                    return &code[start..i];
                }
            }
            b';' | b',' if depth == 0 => return &code[start..i],
            _ => {}
        }
        i += 1;
    }
    &code[start..]
}

/// Literal argument names in `&[("name", ...), ...]` right after `.key(`.
fn arg_names(after_key: &str) -> BTreeSet<String> {
    let body = expression(after_key, 0);
    let mut names = BTreeSet::new();
    let mut rest = body;
    while let Some(p) = rest.find("(\"") {
        let s = &rest[p + 2..];
        if let Some(q) = s.find('"') {
            let name = &s[..q];
            if s[q + 1..].trim_start().starts_with(',') && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                names.insert(name.to_string());
            }
            rest = &s[q..];
        } else {
            break;
        }
    }
    names
}

fn placeholders(s: &str) -> BTreeSet<String> {
    s.match_indices('{').filter_map(|(i, _)| s[i + 1..].find('}').map(|j| s[i + 1..i + 1 + j].to_string())).collect()
}

const CALLS: &[&str] = &[".pass(", ".fail(", ".warn(", ".error(", ".not_applicable(", ".finding(", ".event("];

/// Call sites of the finding constructors: `meta.<status>(` or `m.<status>(`
/// (`.event(` for monitors), and `Finding::new(` itself.
fn calls(code: &str) -> Vec<usize> {
    let b = code.as_bytes();
    let mut out = Vec::new();
    for call in CALLS {
        for (i, _) in code.match_indices(call) {
            // `meta\n    .warn(` is the same call: skip whitespace before the dot.
            let mut end = i;
            while end > 0 && b[end - 1].is_ascii_whitespace() {
                end -= 1;
            }
            let mut s = end;
            while s > 0 && (b[s - 1].is_ascii_alphanumeric() || b[s - 1] == b'_') {
                s -= 1;
            }
            let recv = &code[s..end];
            if recv == "meta" || recv == "m" {
                out.push(s);
            }
        }
    }
    out.extend(code.match_indices("Finding::new(").map(|(i, _)| i));
    out.sort_unstable();
    out
}

/// The variable a `let [mut] x = <expr>` statement binds, when `at` starts its value.
fn bound_name(code: &str, at: usize) -> Option<&str> {
    let before = code[..at].trim_end().strip_suffix('=')?.trim_end();
    let word_start = before.rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))? + 1;
    let name = &before[word_start..];
    let lead = before[..word_start].trim_end();
    (lead.ends_with("let") || lead.ends_with("let mut") || lead.ends_with("mut")).then_some(name)
}

/// Where the key for the finding at `at` is: chained, or `name.key(` later on.
fn key_site<'a>(code: &'a str, at: usize, expr: &'a str) -> Option<&'a str> {
    if let Some(p) = expr.find(".key(") {
        return Some(&expr[p + 5..]);
    }
    let name = bound_name(code, at)?;
    let after = &code[at + expr.len()..];
    let window = &after[..after.len().min(4000)];
    let needle = format!("{name}.key(");
    let mut from = 0;
    while let Some(p) = window[from..].find(&needle) {
        let abs = from + p;
        let ok_before = abs == 0 || !window.as_bytes()[abs - 1].is_ascii_alphanumeric() && window.as_bytes()[abs - 1] != b'_';
        if ok_before {
            return Some(&window[abs + needle.len()..]);
        }
        from = abs + 1;
    }
    None
}

#[test]
fn every_finding_summary_has_a_key_in_every_language() {
    let en = strings("en");
    let mut problems = Vec::new();
    let mut checked = 0;
    for krate in CRATES {
        let mut files = Vec::new();
        rust_files(&root().join(krate).join("src"), &mut files);
        for file in files {
            let rel = file.strip_prefix(root()).unwrap().to_string_lossy().replace('\\', "/");
            if SKIPPED_PATHS.iter().any(|(p, _)| rel.contains(p)) {
                continue;
            }
            let code = code_of(&fs::read_to_string(&file).unwrap());
            for at in calls(&code) {
                let expr = expression(&code, at);
                let line = code[..at].lines().count();
                let first_line = expr.lines().next().unwrap_or("").trim();
                if EXCEPTIONS.iter().any(|(f, frag, _)| rel.ends_with(f) && expr.contains(frag)) {
                    continue;
                }
                checked += 1;
                let Some(site) = key_site(&code, at, expr) else {
                    problems.push(format!("{rel}:{line}: no .key(..) on `{first_line}`"));
                    continue;
                };
                let site = site.trim_start();
                let args = arg_names(&site[site.find(',').map_or(0, |c| c + 1)..]);
                if let Some(lit) = site.strip_prefix('"') {
                    let key = &lit[..lit.find('"').unwrap()];
                    match en.get(key) {
                        None => problems.push(format!("{rel}:{line}: key {key} missing in en.json")),
                        Some(text) => {
                            let missing: Vec<_> = placeholders(text).into_iter().filter(|p| !args.contains(p)).collect();
                            if !missing.is_empty() {
                                problems.push(format!("{rel}:{line}: {key} needs args {missing:?}, has {args:?}"));
                            }
                        }
                    }
                } else if let Some(fmt) = site.strip_prefix("format!(\"") {
                    // A key built at run time: some key must start with its literal prefix.
                    let prefix = &fmt[..fmt.find(['{', '"']).unwrap()];
                    if prefix.len() < 6 || !en.keys().any(|k| k.starts_with(prefix)) {
                        problems.push(format!("{rel}:{line}: no en.json key starts with {prefix:?}"));
                    }
                } else if !site.starts_with("key") && !site.starts_with('&') {
                    problems.push(format!("{rel}:{line}: key is not a literal: `{}`", &site[..site.len().min(40)]));
                }
            }
        }
    }
    assert!(checked > 300, "scanner found only {checked} call sites");
    assert!(problems.is_empty(), "{} findings without translatable text:\n{}", problems.len(), problems.join("\n"));
}

/// Check ids declared in the check crates (`id: "..."` in their `CheckMeta`).
fn check_ids() -> BTreeSet<String> {
    let mut ids = BTreeSet::new();
    for krate in CRATES {
        let mut files = Vec::new();
        rust_files(&root().join(krate).join("src"), &mut files);
        for file in files {
            let code = code_of(&fs::read_to_string(&file).unwrap());
            for (i, _) in code.match_indices("id: \"") {
                let s = &code[i + 5..];
                let id = &s[..s.find('"').unwrap()];
                if id.contains('.') && !id.contains(' ') {
                    ids.insert(id.to_string());
                }
            }
        }
    }
    ids
}

#[test]
fn every_remedy_sentence_exists() {
    use khandaq_core::remedies::{for_finding, text_keys};
    use khandaq_core::{Domain, Finding, Severity, Status};
    let en = strings("en");
    let ids = check_ids();
    assert!(ids.len() > 80, "found only {} check ids", ids.len());
    let mut missing = Vec::new();
    for id in &ids {
        let f = Finding::new(id, Domain::Os, Severity::High, Status::Fail, "probe");
        let Some(r) = for_finding(&f) else { continue };
        for key in text_keys(&r).keys() {
            if !en.contains_key(key) {
                missing.push(format!("{id}: {key}"));
            }
        }
    }
    assert!(missing.is_empty(), "remedy sentences missing in en.json:\n{}", missing.join("\n"));
}

/// Key prefixes of the text a finding is shown with: check titles, summaries, remedies.
const FINDING_PREFIXES: &[&str] = &["check.", "sum.", "rem."];

/// Strings that read the same in every language: product and file names only.
/// Descriptive feature names ("User Account Control") are translated, with the
/// name kept in Latin script.
const SAME_IN_EVERY_LANGUAGE: &[&str] = &[
    "check.net.remote.ssh.on_macos",
    "check.os.device.find_my_device",
    "check.os.device.find_my_device.on_macos",
    "check.os.hardening.apparmor",
    "check.os.hardening.gatekeeper",
    "check.os.persistence.appinit_dlls",
    "check.os.persistence.ld_preload",
    "check.os.persistence.rc_local",
    "check.os.update.livepatch",
    "check.os.update.ubuntu_pro",
];

/// Whether `s` has words to translate once `{placeholders}` and `code` spans are out.
fn has_words(s: &str) -> bool {
    let mut plain = String::new();
    let (mut brace, mut tick) = (false, false);
    for c in s.chars() {
        match c {
            '{' if !tick => brace = true,
            '}' if brace => brace = false,
            '`' => tick = !tick,
            _ if !brace && !tick => plain.push(c),
            _ => {}
        }
    }
    let mut run = 0;
    plain.chars().any(|c| {
        run = if c.is_ascii_alphabetic() { run + 1 } else { 0 };
        run >= 3
    })
}

#[test]
fn every_finding_string_is_translated() {
    let en = strings("en");
    let finding_keys: Vec<(&String, &String)> = en.iter().filter(|(k, _)| FINDING_PREFIXES.iter().any(|p| k.starts_with(p))).collect();
    assert!(finding_keys.len() > 1200, "only {} finding strings in en.json", finding_keys.len());
    for lang in ["ps", "fa-AF"] {
        let other = strings(lang);
        let mut missing = Vec::new();
        let mut english = Vec::new();
        for (k, v) in &finding_keys {
            match other.get(*k) {
                None => missing.push(k.as_str()),
                Some(t) if t == *v && has_words(v) && !SAME_IN_EVERY_LANGUAGE.contains(&k.as_str()) => english.push(k.as_str()),
                Some(_) => {}
            }
        }
        assert!(missing.is_empty(), "{} finding strings missing in {lang}.json:\n{}", missing.len(), missing.join("\n"));
        assert!(english.is_empty(), "{} finding strings still English in {lang}.json:\n{}", english.len(), english.join("\n"));
    }
}

#[test]
fn every_plural_form_of_english_is_in_every_language() {
    let en = strings("en");
    for lang in ["ps", "fa-AF"] {
        let other = strings(lang);
        let missing: Vec<&String> = en.keys().filter(|k| k.ends_with("_one") && !other.contains_key(*k)).collect();
        assert!(missing.is_empty(), "{lang}.json lacks the singular of: {missing:?}");
    }
}

/// Linux checks in [`khandaq_core::remedies::LINUX_ADVICE`]: wherever one gives
/// English advice next to a summary key `sum.<x>`, the app needs `rem.<x>`.
#[test]
fn linux_advice_has_a_sentence() {
    use khandaq_core::remedies::LINUX_ADVICE;
    let en = strings("en");
    let mut missing = Vec::new();
    let mut checked = 0;
    for krate in CRATES {
        let mut files = Vec::new();
        rust_files(&root().join(krate).join("src"), &mut files);
        for file in files {
            let rel = file.strip_prefix(root()).unwrap().to_string_lossy().replace('\\', "/");
            if !rel.contains("/linux/") {
                continue;
            }
            let code = code_of(&fs::read_to_string(&file).unwrap());
            for (i, _) in code.match_indices("\"sum.") {
                let lit = &code[i + 1..];
                let key = &lit[..lit.find('"').unwrap()];
                if !LINUX_ADVICE
                    .iter()
                    .any(|id| key.strip_prefix("sum.").and_then(|k| k.strip_prefix(id)).is_some_and(|r| r.starts_with('.')))
                {
                    continue;
                }
                // This finding's statement: up to the next summary key or `;`.
                let rest = &lit[key.len() + 1..];
                let stop = [rest.find("\"sum."), rest.find(';')].into_iter().flatten().min().unwrap_or(rest.len());
                if !rest[..stop].contains(".remediation(") {
                    continue;
                }
                checked += 1;
                let rem = format!("rem.{}", &key["sum.".len()..]);
                let line = code[..i].lines().count();
                if !en.contains_key(&rem) {
                    missing.push(format!("{rel}:{line}: {rem}"));
                }
                // The SSH checks add `.match` to the summary key for a Match block.
                if en.contains_key(&format!("{key}.match")) && !en.contains_key(&format!("{rem}.match")) {
                    missing.push(format!("{rel}:{line}: {rem}.match"));
                }
            }
        }
    }
    assert!(checked >= 25, "scanner found only {checked} Linux advice sites");
    assert!(missing.is_empty(), "Linux advice without a sentence in en.json:\n{}", missing.join("\n"));
    // The sysctl sentence is filled from the failing setting's summary args.
    assert_eq!(placeholders(&en["rem.os.hardening.sysctl"]), BTreeSet::from(["key".to_string(), "target".to_string()]));
}

/// Checks in [`khandaq_core::remedies::PER_CASE_CHECKS`] take their remedy from
/// `rem.<summary>`: every problem case needs one. The others are pass or
/// not-applicable cases, which get no remedy.
#[test]
fn per_case_checks_have_a_sentence_per_problem() {
    use khandaq_core::remedies::PER_CASE_CHECKS;
    const NOT_PROBLEMS: &[&str] = &[
        "ok",
        "none",
        "none_one",
        "no_profile",
        "no_group",
        "no_socket",
        "admins_only",
        "owner_only",
        "profile",
        "profile_one",
        "many_one",
        // Machine health (wave 5): healthy, not applicable or nothing to read.
        "nvme_ok",
        "ata_ok",
        "os_ok",
        "mac_ok",
        "not_read",
        "no_access",
        "no_ssd",
        "on",
        "linux_timer",
        "linux_mount",
        "unknown",
        "indexing_off",
        "not_running",
    ];
    let en = strings("en");
    let mut checked = 0;
    for id in PER_CASE_CHECKS {
        let prefix = format!("sum.{id}.");
        for key in en.keys().filter(|k| k.starts_with(&prefix)) {
            let case = &key[prefix.len()..];
            if NOT_PROBLEMS.contains(&case) {
                continue;
            }
            checked += 1;
            let rem = format!("rem.{id}.{case}");
            assert!(en.contains_key(&rem), "{key} has no {rem}");
            assert!(placeholders(&en[&rem]).is_subset(&placeholders(&en[key])), "{rem} uses a placeholder {key} does not have");
        }
    }
    assert!(checked >= 15, "only {checked} problem cases found");
}
