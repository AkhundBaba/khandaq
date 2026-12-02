//! `sw.package.upgrade` for Flatpak apps and runtimes in the system-wide
//! installation (`/var/lib/flatpak`, where GNOME Software and Flathub put
//! them by default).
//!
//! - Planning lists `flatpak remote-ls --system --updates`, from flatpak's
//!   cached remote summaries when it has them, so a scan does not download
//!   anything new. Only when no summary was ever cached does it ask the
//!   remote once.
//! - Refs a person masked (`flatpak mask`) are left out and never updated:
//!   `remote-ls --updates` still lists them, so the masks are read and
//!   matched here.
//! - Each ref is updated on its own with `flatpak update --system
//!   --noninteractive -y <ref>`; a running app keeps its old files until it
//!   is closed, so nothing has to be closed first.
//!
//! Per-user installations (`flatpak --user`, in each person's home) are not
//! touched: the agent runs as root and would have to act as that person.

use std::collections::BTreeMap;
use std::time::Duration;

use khandaq_core::updates::ItemState;

use crate::cmd::{self, RunError};
use crate::update::{Installed, Scope, Source, Update};

const LIST_TIMEOUT: Duration = Duration::from_secs(120);
const UPDATE_TIMEOUT: Duration = Duration::from_secs(30 * 60);
const ENV: &[(&str, &str)] = &[("LC_ALL", "C")];
/// Columns asked of `remote-ls`, in this order (tab-separated without a tty).
const REMOTE_COLUMNS: &str = "--columns=ref,application,arch,branch,origin,version,download-size";
/// Columns asked of `list`, in this order.
const LIST_COLUMNS: &str = "--columns=ref,version";

/// One ref split into its parts: `app/org.mozilla.firefox/x86_64/stable`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlatRef {
    pub kind: String,
    pub id: String,
    pub arch: String,
    pub branch: String,
}

impl FlatRef {
    /// A full ref (`app/…` or `runtime/…`), or the kind-less form `flatpak
    /// list` prints (taken as `default_kind`). `None` unless every part is
    /// plain, so a ref can never turn into a command-line option.
    pub fn parse(text: &str, default_kind: &str) -> Option<FlatRef> {
        let parts: Vec<&str> = text.split('/').collect();
        let (kind, rest) = match parts.as_slice() {
            [k, rest @ ..] if *k == "app" || *k == "runtime" => (*k, rest),
            rest => (default_kind, rest),
        };
        let [id, arch, branch] = rest else { return None };
        let plain = |s: &str, extra: &[u8]| {
            !s.is_empty() && !s.starts_with('-') && s.bytes().all(|b| b.is_ascii_alphanumeric() || extra.contains(&b))
        };
        (khandaq_core::safe::ids::flatpak_app(id) && plain(arch, b"_") && plain(branch, b"._-")).then(|| FlatRef {
            kind: kind.to_string(),
            id: id.to_string(),
            arch: arch.to_string(),
            branch: branch.to_string(),
        })
    }

    pub fn full(&self) -> String {
        format!("{}/{}/{}/{}", self.kind, self.id, self.arch, self.branch)
    }

    /// The `name/arch/branch` form `flatpak list` uses.
    fn partial(&self) -> String {
        format!("{}/{}/{}", self.id, self.arch, self.branch)
    }

    /// What a person reads: the app id, plus the branch for runtimes, which
    /// are often installed in several branches side by side.
    pub fn display(&self) -> String {
        if self.kind == "runtime" || self.branch != "stable" { format!("{} {}", self.id, self.branch) } else { self.id.clone() }
    }
}

/// `flatpak list --system --columns=ref,version`: installed version per
/// `name/arch/branch` (empty versions, common for runtimes, are left out).
pub fn parse_installed(output: &str) -> BTreeMap<String, String> {
    output
        .lines()
        .filter_map(|line| {
            let mut cols = line.split('\t');
            let r = FlatRef::parse(cols.next()?.trim(), "app")?;
            let version = cols.next()?.trim();
            (!version.is_empty()).then(|| (r.partial(), version.to_string()))
        })
        .collect()
}

/// `flatpak mask --system`: one pattern per line, indented; nothing (or a
/// sentence without slashes or dots) when there are none.
pub fn parse_masks(output: &str) -> Vec<String> {
    output
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.contains(' ') && (l.contains('.') || l.contains('*')))
        .map(str::to_string)
        .collect()
}

/// Glob with `*` only, as flatpak's own patterns.
fn glob(pattern: &str, text: &str) -> bool {
    match pattern.split_once('*') {
        None => pattern == text,
        Some((head, tail)) => {
            let Some(rest) = text.strip_prefix(head) else { return false };
            (0..=rest.len()).filter(|&i| rest.is_char_boundary(i)).any(|i| glob(tail, &rest[i..]))
        }
    }
}

/// Whether a mask pattern covers `r`. Patterns are `[kind/]id[/arch[/branch]]`
/// with `*` anywhere and empty parts matching anything (`org.gnome.*//45`).
pub fn masked(patterns: &[String], r: &FlatRef) -> bool {
    patterns.iter().any(|p| {
        let p = p.as_str();
        let (kind, rest) = match p.split_once('/') {
            Some((k, rest)) if k == "app" || k == "runtime" => (Some(k), rest),
            _ => (None, p),
        };
        if kind.is_some_and(|k| k != r.kind) {
            return false;
        }
        let mut parts = rest.split('/');
        let mut part = |value: &str| parts.next().is_none_or(|want| want.is_empty() || glob(want, value));
        part(&r.id) && part(&r.arch) && part(&r.branch)
    })
}

/// "108.8 kB", "1.5 MB", "117 bytes" (GLib's decimal units) as bytes. GLib
/// puts a no-break space before the unit, which `LC_ALL=C` prints as `?`.
pub fn parse_size(text: &str) -> Option<u64> {
    let text = text.trim();
    let split = text.find(|c: char| !(c.is_ascii_digit() || c == '.' || c == ',')).unwrap_or(text.len());
    let number: f64 = text[..split].replace(',', ".").parse().ok()?;
    let unit = text[split..].trim_start_matches(|c: char| !c.is_ascii_alphabetic());
    let unit = match unit {
        "" | "byte" | "bytes" | "B" => 1.0,
        "kB" | "KB" => 1e3,
        "MB" => 1e6,
        "GB" => 1e9,
        "TB" => 1e12,
        _ => return None,
    };
    Some((number * unit).round() as u64)
}

/// `flatpak remote-ls --system --updates` rows (see [`REMOTE_COLUMNS`]),
/// minus masked refs, which come back as the second list.
pub fn parse_updates(output: &str, installed: &BTreeMap<String, String>, masks: &[String]) -> (Vec<Update>, Vec<String>) {
    let mut ups = Vec::new();
    let mut held = Vec::new();
    for line in output.lines() {
        let cols: Vec<&str> = line.split('\t').map(str::trim).collect();
        let Some(r) = cols.first().and_then(|c| FlatRef::parse(c, "app")) else { continue };
        if masked(masks, &r) {
            held.push(r.display());
            continue;
        }
        let to = cols.get(5).filter(|v| !v.is_empty()).map(|v| v.to_string());
        ups.push(Update {
            source: Source::Flatpak,
            name: r.display(),
            key: r.full(),
            from: installed.get(&r.partial()).cloned(),
            to,
            kb: None,
            security: false,
            reboot: false,
            definitions: false,
            size_bytes: cols.get(6).and_then(|s| parse_size(s)),
            scope: Scope::Machine,
        });
    }
    (ups, held)
}

fn flatpak() -> String {
    #[cfg(unix)]
    if let Some(p) = khandaq_core::safe::unix::system_binary("flatpak") {
        return p.to_string_lossy().into_owned();
    }
    "/usr/bin/flatpak".into()
}

/// Runs a read-only flatpak command; `Ok(None)` when flatpak is missing.
fn read(args: &[&str]) -> Result<Option<cmd::Output>, String> {
    match cmd::run(&flatpak(), args, ENV, LIST_TIMEOUT) {
        Ok(out) => Ok(Some(out)),
        Err(RunError::NotFound(_)) => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

/// Read-only. `Ok(None)` when flatpak is not installed. The second list
/// names masked refs that were left out.
pub fn pending() -> crate::update::Pending {
    if !cfg!(target_os = "linux") {
        return Ok(None);
    }
    let Some(listed) = read(&["list", "--system", LIST_COLUMNS])? else { return Ok(None) };
    if !listed.success() {
        return Err(format!("flatpak list failed: {}", listed.tail(2)));
    }
    let installed = parse_installed(&listed.stdout);
    if listed.stdout.trim().is_empty() {
        // Installed but unused: nothing to update, and no remote to ask.
        return Ok(Some((Vec::new(), Vec::new())));
    }
    let masks = read(&["mask", "--system"])?.filter(|o| o.success()).map(|o| parse_masks(&o.stdout)).unwrap_or_default();
    let mut out = read(&["remote-ls", "--system", "--updates", "--cached", REMOTE_COLUMNS])?.ok_or("flatpak vanished")?;
    if !out.success() && out.tail(3).contains("No cached summary") {
        // A remote never asked yet (a fresh install): ask it once.
        out = read(&["remote-ls", "--system", "--updates", REMOTE_COLUMNS])?.ok_or("flatpak vanished")?;
    }
    if !out.success() {
        return Err(format!("flatpak remote-ls failed: {}", out.tail(2)));
    }
    Ok(Some(parse_updates(&out.stdout, &installed, &masks)))
}

/// flatpak's error text, with the cases people can act on said plainly.
fn explain(tail: &str) -> String {
    let last = tail.lines().last().unwrap_or(tail).trim();
    let last = last.strip_prefix("error: ").or_else(|| last.strip_prefix("Error: ")).unwrap_or(last);
    if last.contains("not installed") {
        return "no longer installed".into();
    }
    if last.contains("Could not resolve") || last.contains("Unable to load summary") || last.contains("While fetching") {
        return format!("the Flatpak remote could not be reached ({last})");
    }
    last.to_string()
}

/// Updates one ref. A mask placed since planning wins.
pub fn update(u: &Update, stage: &dyn Fn(ItemState, Option<u8>)) -> Installed {
    let Some(r) = FlatRef::parse(&u.key, "app") else {
        return Installed::failed(format!("{:?} is not a valid Flatpak ref", u.key));
    };
    if let Ok(Some(o)) = read(&["mask", "--system"])
        && o.success()
        && masked(&parse_masks(&o.stdout), &r)
    {
        return Installed::failed("masked in Flatpak (flatpak mask); not updated");
    }
    stage(ItemState::Installing, None);
    let full = r.full();
    match cmd::run_change(&flatpak(), &["update", "--system", "--noninteractive", "-y", "--", &full], ENV, UPDATE_TIMEOUT) {
        Ok(o) if o.success() => Installed { succeeded: true, detail: String::new(), reboot_required: false },
        Ok(o) => Installed::failed(explain(&o.tail(3))),
        Err(e) => Installed::failed(e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // flatpak 1.14.6 on Ubuntu 24.04 (columns as above). The first row is
    // real `LC_ALL=C` output, the no-break space before "kB" printed as `?`.
    const REMOTE_LS: &str = "runtime/org.gtk.Gtk3theme.Arc-Dark/x86_64/3.22\torg.gtk.Gtk3theme.Arc-Dark\tx86_64\t3.22\tflathub\t\t108.8?kB\n\
                             app/org.mozilla.firefox/x86_64/stable\torg.mozilla.firefox\tx86_64\tstable\tflathub\t133.0\t95.2 MB\n\
                             runtime/org.gnome.Platform/x86_64/46\torg.gnome.Platform\tx86_64\t46\tflathub\t\t1.1 GB\n";
    const LIST: &str = "org.gtk.Gtk3theme.Arc-Dark/x86_64/3.22\t\n\
                        org.mozilla.firefox/x86_64/stable\t132.0.2\n\
                        org.gnome.Platform/x86_64/46\t\n";

    fn r(text: &str) -> FlatRef {
        FlatRef::parse(text, "app").unwrap()
    }

    #[test]
    fn refs_parse_only_when_plain() {
        assert_eq!(r("runtime/org.gnome.Platform/x86_64/46").full(), "runtime/org.gnome.Platform/x86_64/46");
        assert_eq!(r("org.mozilla.firefox/x86_64/stable").full(), "app/org.mozilla.firefox/x86_64/stable");
        assert_eq!(r("org.mozilla.firefox/x86_64/stable").display(), "org.mozilla.firefox");
        assert_eq!(r("runtime/org.gnome.Platform/x86_64/46").display(), "org.gnome.Platform 46");
        for bad in [
            "--all/x86_64/stable",
            "app/org.mozilla.firefox/x86_64",
            "app/org.mozilla.firefox/x86_64/-y",
            "app/org.mozilla.firefox/x86 64/stable",
            "app/org.mozilla.firefox/x86_64/stable/extra",
            "extension/org.a.b/x86_64/1",
            "",
        ] {
            assert!(FlatRef::parse(bad, "app").is_none(), "{bad:?}");
        }
    }

    #[test]
    fn updates_carry_versions_and_sizes() {
        let installed = parse_installed(LIST);
        assert_eq!(installed.len(), 1, "empty versions are left out");
        let (ups, held) = parse_updates(REMOTE_LS, &installed, &[]);
        assert!(held.is_empty());
        let firefox = ups.iter().find(|u| u.name == "org.mozilla.firefox").unwrap();
        assert_eq!(firefox.key, "app/org.mozilla.firefox/x86_64/stable");
        assert_eq!((firefox.from.as_deref(), firefox.to.as_deref()), (Some("132.0.2"), Some("133.0")));
        assert_eq!(firefox.size_bytes, Some(95_200_000));
        assert_eq!(firefox.source, Source::Flatpak);
        let theme = &ups[0];
        assert_eq!((theme.from.as_deref(), theme.to.as_deref(), theme.size_bytes), (None, None, Some(108_800)));
        assert_eq!(ups[2].size_bytes, Some(1_100_000_000));
    }

    #[test]
    fn masked_refs_are_held() {
        let masks = parse_masks("  org.mozilla.firefox\n  runtime/org.gnome.*//46\n");
        assert_eq!(masks, ["org.mozilla.firefox", "runtime/org.gnome.*//46"]);
        let (ups, held) = parse_updates(REMOTE_LS, &BTreeMap::new(), &masks);
        assert_eq!(held, ["org.mozilla.firefox", "org.gnome.Platform 46"]);
        assert_eq!(ups.iter().map(|u| u.key.as_str()).collect::<Vec<_>>(), ["runtime/org.gtk.Gtk3theme.Arc-Dark/x86_64/3.22"]);
        assert!(parse_masks("No masked patterns\n").is_empty());
    }

    #[test]
    fn mask_patterns_match_like_flatpak() {
        let ff = r("app/org.mozilla.firefox/x86_64/stable");
        let yes = [
            "org.mozilla.firefox",
            "org.mozilla.*",
            "app/org.mozilla.firefox",
            "*",
            "org.mozilla.firefox/x86_64",
            "org.mozilla.firefox//stable",
        ];
        for p in yes {
            assert!(masked(&[p.into()], &ff), "{p}");
        }
        let no = [
            "org.mozilla.firefox.Locale",
            "runtime/org.mozilla.firefox",
            "org.mozilla.firefox/aarch64",
            "org.mozilla.firefox//beta",
            "org.gnome.*",
        ];
        for p in no {
            assert!(!masked(&[p.into()], &ff), "{p}");
        }
    }

    #[test]
    fn sizes_read_glib_units() {
        assert_eq!(parse_size("117 bytes"), Some(117));
        assert_eq!(parse_size("944.3 kB"), Some(944_300));
        assert_eq!(parse_size("1.5 MB"), Some(1_500_000));
        assert_eq!(parse_size("108.8\u{a0}kB"), Some(108_800));
        assert_eq!(parse_size("108.8?kB"), Some(108_800));
        assert_eq!(parse_size(""), None);
        assert_eq!(parse_size("lots"), None);
    }

    #[test]
    fn errors_read_plainly() {
        assert_eq!(explain("error: app/org.a.b/x86_64/stable not installed"), "no longer installed");
        assert!(
            explain("Updating x\nerror: Unable to load summary from remote flathub: Could not resolve hostname")
                .starts_with("the Flatpak remote could not be reached")
        );
        assert_eq!(explain("Error: boom"), "boom");
    }

    /// Live, as root on a Linux machine with a system-wide Flatpak:
    /// `cargo test -p khandaq-patch -- --ignored live_flatpak --nocapture`.
    /// With `KQ_LIVE_FLATPAK=<full ref>` it also updates that ref.
    #[test]
    #[ignore]
    fn live_flatpak() {
        let pending = pending();
        eprintln!("pending: {pending:#?}");
        let (ups, _) = pending.unwrap().expect("flatpak is installed");
        if let Ok(key) = std::env::var("KQ_LIVE_FLATPAK") {
            let u = ups.iter().find(|u| u.key == key).expect("that ref is waiting");
            let out = update(u, &|s, p| eprintln!("{s:?} {p:?}"));
            eprintln!("update: {out:?}");
            assert!(out.succeeded, "{}", out.detail);
            let (after, _) = super::pending().unwrap().unwrap();
            assert!(!after.iter().any(|a| a.key == key), "still listed after the update");
        }
    }

    #[test]
    fn update_validates_refs() {
        let mut u = crate::update::tests::upd(Source::Flatpak, "x", false, false);
        u.key = "--delete-data".into();
        let out = update(&u, &|_, _| {});
        assert!(!out.succeeded && out.detail.contains("not a valid Flatpak ref"), "{}", out.detail);
    }
}
