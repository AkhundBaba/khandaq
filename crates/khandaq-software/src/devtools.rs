//! Developer tool settings that leak or invite trouble:
//! - `sw.dev.git_credentials`: Git saving passwords in a plain file
//!   (`credential.helper store`), and who can read that file.
//! - `sw.dev.pip_index`: pip told to look in a second package index
//!   (`extra-index-url`, the dependency-confusion setup) or to use plain http.
//!
//! Config files are read with the user-file rules (no links, owner checked,
//! size capped). The credentials file itself is never opened: only its
//! metadata is read. Index URLs are reduced to their host, so a token in a
//! URL never reaches a finding.

use std::path::{Path, PathBuf};
use std::time::Duration;

use khandaq_core::safe::userfile::{self, Home, Owner};
use khandaq_core::{Check, CheckContext, CheckError, CheckMeta, Domain, Finding, Severity, Targets};

/// Label for machine-wide settings.
const ALL_USERS: &str = "(all users)";
/// Config files bigger than this are skipped.
const MAX_CONFIG: u64 = 1024 * 1024;

/// Strips a `#`/`;` comment that is not inside double quotes.
fn strip_comment(line: &str) -> &str {
    let mut quoted = false;
    for (i, c) in line.char_indices() {
        match c {
            '"' => quoted = !quoted,
            '#' | ';' if !quoted => return &line[..i],
            _ => {}
        }
    }
    line
}

/// `credential.helper` values from one git config file, in order. Covers
/// `[credential]`, `[credential "<url>"]` and `[credential.<url>]`.
/// shortcut: `include.path` files are not followed; add if seen in practice.
pub fn credential_helpers(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut in_credential = false;
    for raw in text.lines() {
        let line = strip_comment(raw).trim();
        if let Some(header) = line.strip_prefix('[') {
            let name = header.split(|c: char| c == ']' || c == '"' || c == '.' || c.is_whitespace()).next().unwrap_or("");
            in_credential = name.eq_ignore_ascii_case("credential");
            continue;
        }
        if !in_credential {
            continue;
        }
        let (key, value) = line.split_once('=').map_or((line, ""), |(k, v)| (k.trim(), v.trim()));
        if key.eq_ignore_ascii_case("helper") {
            out.push(value.trim_matches('"').trim().to_string());
        }
    }
    out
}

/// The helper that stores passwords in a plain file, from the helpers in
/// the order git reads them (system, then global). An empty value clears
/// the list, as in git.
pub fn plain_store(helpers: &[String]) -> Option<String> {
    let mut active: Vec<&String> = Vec::new();
    for h in helpers {
        if h.is_empty() {
            active.clear();
        } else {
            active.push(h);
        }
    }
    active
        .into_iter()
        .find(|h| {
            let cmd = h.split_whitespace().next().unwrap_or("");
            let base = cmd.rsplit(['/', '\\']).next().unwrap_or(cmd).trim_end_matches(".exe");
            base == "store" || base == "git-credential-store"
        })
        .cloned()
}

/// A plain-text Git credentials file, by metadata only.
#[derive(Debug, Clone, PartialEq)]
pub struct CredFile {
    pub path: PathBuf,
    /// Unix mode bits; `None` where not known (Windows).
    pub mode: Option<u32>,
}

/// What one user's Git setup looks like.
#[derive(Debug, Clone, PartialEq)]
pub struct GitUser {
    pub user: String,
    pub store_helper: Option<String>,
    pub files: Vec<CredFile>,
}

pub fn assess_git(meta: &CheckMeta, users: &[GitUser], any_config: bool) -> Vec<Finding> {
    let mut out = Vec::new();
    for u in users {
        // Every account can read it; with user-private groups (Ubuntu) group read is often only the owner.
        let exposed: Vec<&CredFile> = u.files.iter().filter(|f| f.mode.is_some_and(|m| m & 0o004 != 0)).collect();
        let group: Vec<&CredFile> = u.files.iter().filter(|f| f.mode.is_some_and(|m| m & 0o040 != 0)).collect();
        let files = u.files.iter().map(|f| f.path.display().to_string()).collect::<Vec<_>>().join(", ");
        let mut f = if !exposed.is_empty() {
            let path = exposed[0].path.display().to_string();
            let mut f = meta
                .fail(format!("{}: Git's plain-text password file {path} can be read by other accounts", u.user))
                .key("sum.sw.dev.git_credentials.exposed", &[("user", &u.user), ("path", &path)]);
            f.severity = Severity::High;
            f
        } else if !group.is_empty() {
            let path = group[0].path.display().to_string();
            let mut f = meta
                .warn(format!("{}: members of the file's group can read Git's plain-text password file {path}", u.user))
                .key("sum.sw.dev.git_credentials.group_read", &[("user", &u.user), ("path", &path)]);
            f.severity = Severity::Medium;
            f
        } else if let Some(helper) = &u.store_helper {
            let mut f = meta
                .warn(format!("{}: Git saves passwords and tokens in a plain file (credential.helper {helper})", u.user))
                .key("sum.sw.dev.git_credentials.store", &[("user", &u.user)])
                .evidence("helper", helper);
            f.severity = Severity::Medium;
            f
        } else if !u.files.is_empty() {
            let mut f = meta
                .warn(format!("{}: a plain-text Git credentials file is still there ({files})", u.user))
                .key("sum.sw.dev.git_credentials.leftover", &[("user", &u.user), ("path", &files)]);
            f.severity = Severity::Low;
            f
        } else {
            continue;
        };
        f = f.evidence("user", &u.user).remediation(
            "Use the system's credential manager (Git Credential Manager, osxkeychain or libsecret) instead of 'store', change the saved passwords and tokens, and delete the file.",
        );
        if !files.is_empty() {
            f = f.evidence("files", &files);
        }
        out.push(f);
    }
    if out.is_empty() {
        out.push(if any_config || !users.is_empty() {
            meta.pass("Git does not keep passwords in a plain file").key("sum.sw.dev.git_credentials.ok", &[])
        } else {
            meta.not_applicable("No Git configuration found").key("sum.sw.dev.git_credentials.none", &[])
        });
    }
    out
}

/// One `index-url` / `extra-index-url` value and where it came from.
#[derive(Debug, Clone, PartialEq)]
pub struct IndexUrl {
    pub extra: bool,
    pub url: String,
}

/// Index URLs from a pip config file (any section). Values may hold several
/// URLs and continue on indented lines. pip accepts `-` or `_` in keys.
pub fn pip_index_urls(text: &str) -> Vec<IndexUrl> {
    let mut out = Vec::new();
    let mut current: Option<bool> = None;
    for raw in text.lines() {
        let continued = raw.starts_with([' ', '\t']);
        let line = strip_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        let value = if continued && current.is_some() && !line.contains('=') {
            line
        } else {
            current = None;
            if line.starts_with('[') {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else { continue };
            current = match key.trim().to_ascii_lowercase().replace('_', "-").as_str() {
                "index-url" => Some(false),
                "extra-index-url" => Some(true),
                _ => None,
            };
            value
        };
        if let Some(extra) = current {
            out.extend(value.split_whitespace().map(|u| IndexUrl { extra, url: u.to_string() }));
        }
    }
    out
}

/// The host of a URL, without user info (which may hold a token) or port.
/// The URL comes from a user's file and the host is shown in findings, so
/// only plain host names and IP addresses pass (`a-z 0-9 . - :`, IDN hosts in
/// their `xn--` form), at most 253 characters: no control, bidi or tag characters.
pub fn url_host(url: &str) -> Option<String> {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let authority = rest.split(['/', '?', '#']).next()?;
    let hostport = authority.rsplit('@').next()?;
    let host = if let Some(v6) = hostport.strip_prefix('[') { v6.split(']').next()? } else { hostport.split(':').next()? };
    let host = host.to_ascii_lowercase();
    let plain = host.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b':'));
    (plain && !host.is_empty() && host.len() <= 253).then_some(host)
}

/// Vendor package indexes their own install guides tell people to add as an
/// extra index, from `data/known-package-indexes.txt`.
const KNOWN_INDEXES: &str = include_str!("../data/known-package-indexes.txt");

/// Whether `host` is one of the `rules` hosts or below one.
fn vendor_index(host: &str, rules: &str) -> bool {
    rules
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .any(|known| host == known || host.strip_suffix(known).is_some_and(|rest| rest.ends_with('.')))
}

fn plain_http(url: &str) -> bool {
    url.get(..7).is_some_and(|s| s.eq_ignore_ascii_case("http://"))
        && !matches!(url_host(url).as_deref(), Some("localhost" | "127.0.0.1" | "::1"))
}

/// A pip setting found: who it applies to, where it is set, and the URLs.
#[derive(Debug, Clone, PartialEq)]
pub struct PipSource {
    pub user: String,
    pub place: String,
    pub urls: Vec<IndexUrl>,
}

pub fn assess_pip(meta: &CheckMeta, sources: &[PipSource]) -> Vec<Finding> {
    let mut out = Vec::new();
    for s in sources {
        for u in &s.urls {
            let host = url_host(&u.url).unwrap_or_else(|| "?".into());
            let base = |f: Finding| {
                let mut f = f.evidence("user", &s.user).evidence("where", &s.place).evidence("host", &host);
                f.severity = Severity::Medium;
                f
            };
            if u.extra && vendor_index(&host, KNOWN_INDEXES) {
                let mut f = base(
                    meta.warn(format!("pip also looks for packages on {host}, a vendor's official index ({})", s.place))
                        .key("sum.sw.dev.pip_index.extra_vendor", &[("host", &host), ("where", &s.place)])
                        .remediation("Fine if you installed that vendor's packages this way; pin versions so a same-named package elsewhere is not picked."),
                );
                f.severity = Severity::Low;
                out.push(f);
            } else if u.extra {
                out.push(base(
                    meta.warn(format!(
                        "pip also looks for packages on {host} ({}), so a public package can replace a private one",
                        s.place
                    ))
                    .key("sum.sw.dev.pip_index.extra", &[("host", &host), ("where", &s.place)])
                    .remediation(
                        "Use a single index that proxies the public one (index-url), or pin private packages to their index with hashes.",
                    ),
                ));
            }
            if plain_http(&u.url) {
                out.push(base(
                    meta.warn(format!("pip downloads packages from {host} over plain http ({})", s.place))
                        .key("sum.sw.dev.pip_index.http", &[("host", &host), ("where", &s.place)])
                        .remediation("Change the index address to https."),
                ));
            }
        }
    }
    if out.is_empty() {
        out.push(if sources.is_empty() {
            meta.not_applicable("No pip configuration found").key("sum.sw.dev.pip_index.none", &[])
        } else {
            meta.pass("pip uses one package index over https").key("sum.sw.dev.pip_index.ok", &[])
        });
    }
    out
}

// ---- probes --------------------------------------------------------------

fn machine_paths(windows: &[&str], linux: &[&str], macos: &[&str]) -> Vec<PathBuf> {
    if cfg!(windows) {
        let pf = std::env::var_os("ProgramFiles").map(PathBuf::from);
        let pd = std::env::var_os("ProgramData").map(PathBuf::from);
        windows
            .iter()
            .filter_map(|p| {
                let (root, rel) = p.split_once('/')?;
                Some(match root {
                    "%ProgramFiles%" => pf.as_ref()?.join(rel),
                    _ => pd.as_ref()?.join(rel),
                })
            })
            .collect()
    } else if cfg!(target_os = "macos") {
        macos.iter().map(PathBuf::from).collect()
    } else {
        linux.iter().map(PathBuf::from).collect()
    }
}

fn user_paths(home: &Home, windows: &[&str], unix: &[&str], macos: &[&str]) -> Vec<PathBuf> {
    let rels: Vec<&str> = if cfg!(windows) {
        windows.to_vec()
    } else if cfg!(target_os = "macos") {
        unix.iter().chain(macos).copied().collect()
    } else {
        unix.to_vec()
    };
    rels.into_iter().map(|r| home.path.join(r)).collect()
}

/// Metadata of a credentials file; never opened, and a link is ignored.
fn cred_file(path: &Path) -> Option<CredFile> {
    // Probed without following a link (on Windows not even one partway).
    if userfile::kind(path) != Some(userfile::Kind::File) {
        return None;
    }
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::PermissionsExt;
        // path-ok: Unix, after `kind`; links above the last name are followed there by design.
        Some(std::fs::symlink_metadata(path).ok()?.permissions().mode())
    };
    // shortcut: Windows ACLs are not read; profile folders are private by default. Read the DACL if a case shows up.
    #[cfg(not(unix))]
    let mode = None;
    Some(CredFile { path: path.to_path_buf(), mode })
}

fn probe_git() -> (Vec<GitUser>, bool) {
    let mut any_config = false;
    let mut system = Vec::new();
    for p in machine_paths(
        &["%ProgramFiles%/Git/etc/gitconfig", "%ProgramData%/Git/config"],
        &["/etc/gitconfig"],
        &["/etc/gitconfig", "/Library/Developer/CommandLineTools/usr/share/git-core/gitconfig"],
    ) {
        if let Some(text) = userfile::read_text(&p, &Owner::Machine, MAX_CONFIG) {
            any_config = true;
            system.extend(credential_helpers(&text));
        }
    }
    let mut users = Vec::new();
    for home in userfile::homes() {
        let mut helpers = system.clone();
        for p in [home.path.join(".gitconfig"), home.path.join(".config/git/config")] {
            if let Some(text) = userfile::read_text(&p, &home.owner, MAX_CONFIG) {
                any_config = true;
                helpers.extend(credential_helpers(&text));
            }
        }
        let files: Vec<CredFile> =
            [home.path.join(".git-credentials"), home.path.join(".config/git/credentials")].iter().filter_map(|p| cred_file(p)).collect();
        let store_helper = plain_store(&helpers);
        if store_helper.is_some() || !files.is_empty() {
            users.push(GitUser { user: home.name.clone(), store_helper, files });
        }
    }
    (users, any_config)
}

fn probe_pip() -> Vec<PipSource> {
    let mut out = Vec::new();
    let mut add = |user: &str, place: String, text: &str| {
        let urls = pip_index_urls(text);
        out.push(PipSource { user: user.to_string(), place, urls });
    };
    for p in machine_paths(
        &["%ProgramData%/pip/pip.ini"],
        &["/etc/pip.conf", "/etc/xdg/pip/pip.conf"],
        &["/Library/Application Support/pip/pip.conf"],
    ) {
        if let Some(text) = userfile::read_text(&p, &Owner::Machine, MAX_CONFIG) {
            add(ALL_USERS, p.display().to_string(), &text);
        }
    }
    for home in userfile::homes() {
        for p in user_paths(
            &home,
            &[r"AppData\Roaming\pip\pip.ini", r"pip\pip.ini"],
            &[".config/pip/pip.conf", ".pip/pip.conf"],
            &["Library/Application Support/pip/pip.conf"],
        ) {
            if let Some(text) = userfile::read_text(&p, &home.owner, MAX_CONFIG) {
                add(&home.name, p.display().to_string(), &text);
            }
        }
    }
    // The agent's own environment (machine-wide variables on Windows).
    for (var, extra) in [("PIP_INDEX_URL", false), ("PIP_EXTRA_INDEX_URL", true)] {
        if let Ok(value) = std::env::var(var) {
            let urls = value.split_whitespace().map(|u| IndexUrl { extra, url: u.to_string() }).collect();
            out.push(PipSource { user: ALL_USERS.into(), place: var.into(), urls });
        }
    }
    out
}

pub struct DevCheck {
    meta: CheckMeta,
    run: fn(&CheckMeta) -> Vec<Finding>,
}

impl Check for DevCheck {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    fn run(&self, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        // Profiles reached through a link are said to be unchecked, never a silent pass.
        Ok(khandaq_core::safe::userfile::report_linked(&self.meta, (self.run)(&self.meta)))
    }
}

pub fn checks() -> Vec<Box<dyn Check>> {
    let meta = |id, title, severity, description| CheckMeta {
        id,
        title,
        domain: Domain::Software,
        targets: Targets::EVERYWHERE,
        severity,
        description,
        requires_admin: false,
        interval: Duration::from_secs(12 * 60 * 60),
    };
    vec![
        Box::new(DevCheck {
            meta: meta(
                "sw.dev.git_credentials",
                "Git passwords in a plain file",
                Severity::Medium,
                "Git's 'store' credential helper writes passwords and tokens unencrypted to ~/.git-credentials, where malware and other accounts can read them.",
            ),
            run: |m| {
                let (users, any) = probe_git();
                assess_git(m, &users, any)
            },
        }),
        Box::new(DevCheck {
            meta: meta(
                "sw.dev.pip_index",
                "pip package sources",
                Severity::Medium,
                "An extra package index lets a public package with the same name replace a private one (dependency confusion); plain http lets anyone on the network swap packages.",
            ),
            run: |m| assess_pip(m, &probe_pip()),
        }),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_core::Status;

    fn meta() -> CheckMeta {
        checks().into_iter().next().unwrap().meta().clone()
    }

    #[test]
    fn reads_credential_helpers() {
        let text = "[user]\n\tname = A\n[credential]\n\thelper = cache --timeout=60 ; comment\n\
                    [credential \"https://git.example.com\"]\n\tHelper = \"store --file ~/.creds\"\n\
                    [credential.https://other.example]\n helper=\n[core]\nhelper = store\n";
        assert_eq!(credential_helpers(text), ["cache --timeout=60", "store --file ~/.creds", ""]);
    }

    #[test]
    fn finds_the_store_helper() {
        let h = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(plain_store(&h(&["manager"])), None);
        assert_eq!(plain_store(&h(&["store"])).as_deref(), Some("store"));
        assert_eq!(
            plain_store(&h(&["/usr/lib/git-core/git-credential-store --file x"])).as_deref(),
            Some("/usr/lib/git-core/git-credential-store --file x")
        );
        // A later empty value clears the system's helper.
        assert_eq!(plain_store(&h(&["store", "", "osxkeychain"])), None);
        assert_eq!(plain_store(&h(&["storehouse"])), None);
    }

    #[test]
    fn git_findings() {
        let m = meta();
        let file = |mode| CredFile { path: PathBuf::from("/home/alice/.git-credentials"), mode };
        let u = |helper: Option<&str>, files| GitUser { user: "alice".into(), store_helper: helper.map(str::to_string), files };
        let out = assess_git(&m, &[u(Some("store"), vec![file(Some(0o100644))])], true);
        assert_eq!((out[0].status, out[0].severity), (Status::Fail, Severity::High));
        let out = assess_git(&m, &[u(None, vec![file(Some(0o100640))])], true);
        assert_eq!((out[0].status, out[0].severity), (Status::Warn, Severity::Medium));
        assert_eq!(out[0].summary_key.as_ref().unwrap().key, "sum.sw.dev.git_credentials.group_read");
        let out = assess_git(&m, &[u(Some("store"), vec![file(Some(0o100600))])], true);
        assert_eq!((out[0].status, out[0].severity), (Status::Warn, Severity::Medium));
        let out = assess_git(&m, &[u(None, vec![file(None)])], true);
        assert_eq!((out[0].status, out[0].severity), (Status::Warn, Severity::Low));
        assert_eq!(assess_git(&m, &[], true)[0].status, Status::Pass);
        assert_eq!(assess_git(&m, &[], false)[0].status, Status::NotApplicable);
    }

    #[test]
    fn reads_pip_index_urls() {
        let text = "[global]\nindex-url = https://pypi.example.org/simple\nextra-index-url =\n    https://u:secret@pkgs.example.net/simple\n    http://mirror.example.com:8080/simple # c\ntimeout = 5\n\n[install]\nextra_index_url = https://b.example\n";
        let urls = pip_index_urls(text);
        assert_eq!(
            urls,
            [
                IndexUrl { extra: false, url: "https://pypi.example.org/simple".into() },
                IndexUrl { extra: true, url: "https://u:secret@pkgs.example.net/simple".into() },
                IndexUrl { extra: true, url: "http://mirror.example.com:8080/simple".into() },
                IndexUrl { extra: true, url: "https://b.example".into() },
            ]
        );
    }

    #[test]
    fn hosts_drop_tokens_and_ports() {
        assert_eq!(url_host("https://u:tok@pkgs.example.net/simple").as_deref(), Some("pkgs.example.net"));
        assert_eq!(url_host("http://Mirror.Example.com:8080/x").as_deref(), Some("mirror.example.com"));
        assert_eq!(url_host("http://[::1]:3141/root").as_deref(), Some("::1"));
        assert_eq!(url_host("https://tok@/x"), None);
        assert_eq!(url_host("https://xn--bcher-kva.example/x").as_deref(), Some("xn--bcher-kva.example"));
        assert_eq!(url_host("https://ex\u{202e}ample.com/"), None, "bidi override");
        assert_eq!(url_host("https://a\u{7}b.example/"), None, "control character");
        assert_eq!(url_host("https://b\u{fc}cher.example/"), None, "raw non-ASCII");
        assert_eq!(url_host(&format!("https://{}.example/", "a".repeat(260))), None, "too long");
        assert!(plain_http("http://mirror.example.com/simple"));
        assert!(!plain_http("http://localhost:3141/simple"));
        assert!(!plain_http("https://pypi.example.org/simple"));
    }

    #[test]
    fn pip_findings_name_the_host_only() {
        let m = meta();
        let src = |urls: Vec<IndexUrl>| PipSource { user: "alice".into(), place: "pip.conf".into(), urls };
        let out = assess_pip(&m, &[src(vec![IndexUrl { extra: true, url: "http://u:secret@pkgs.example.net/simple".into() }])]);
        assert_eq!(out.len(), 2);
        assert!(out.iter().all(|f| f.status == Status::Warn && !format!("{f:?}").contains("secret")));
        assert_eq!(
            assess_pip(&m, &[src(vec![IndexUrl { extra: false, url: "https://pypi.example.org/simple".into() }])])[0].status,
            Status::Pass
        );
        assert_eq!(assess_pip(&m, &[])[0].status, Status::NotApplicable);
        let out = assess_pip(&m, &[src(vec![IndexUrl { extra: true, url: "https://download.pytorch.org/whl/cu124".into() }])]);
        assert_eq!((out.len(), out[0].status, out[0].severity), (1, Status::Warn, Severity::Low));
        assert_eq!(out[0].summary_key.as_ref().unwrap().key, "sum.sw.dev.pip_index.extra_vendor");
        assert!(vendor_index("pypi.ngc.nvidia.com", "pypi.nvidia.com\nngc.nvidia.com\n"));
        assert!(!vendor_index("evilnvidia.com", "nvidia.com\n"));
    }
}
