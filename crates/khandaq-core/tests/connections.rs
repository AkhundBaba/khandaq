//! The connection registry (`khandaq_core::privacy::connections`) against
//! what depends on it:
//! - `docs/privacy-connections.md` is generated from it;
//! - the app's English strings (`privacy.conn.<id>.*`) carry its texts;
//! - every source file that opens a network connection, and every web
//!   address in the code, is accounted for.
//!
//! After changing the registry, regenerate the document with
//! `KHANDAQ_BLESS=1 cargo test -p khandaq-core --test connections`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use khandaq_core::privacy::connections::{self, DESTINATIONS};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn bless() -> bool {
    std::env::var_os("KHANDAQ_BLESS").is_some()
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_default().replace("\r\n", "\n")
}

#[test]
fn the_document_matches_the_registry() {
    let path = root().join("docs/privacy-connections.md");
    let want = connections::markdown();
    if bless() {
        std::fs::write(&path, &want).unwrap();
    }
    assert!(
        read(&path) == want,
        "docs/privacy-connections.md is out of date with the registry; run KHANDAQ_BLESS=1 cargo test -p khandaq-core --test connections"
    );
}

const EN: &str = "crates/khandaq-app/ui/i18n/en.json";

/// The app's `privacy.conn.<id>.*` strings (Settings → Privacy, session 5B)
/// exist for every entry, say what the registry says, and none is left for a
/// removed entry. A changed text: change en.json to match, and ps/fa-AF too.
#[test]
fn the_app_strings_match_the_registry() {
    let strings: BTreeMap<String, serde_json::Value> = serde_json::from_str(&read(&root().join(EN))).expect("en.json parses");
    let mut wanted = BTreeSet::new();
    for d in DESTINATIONS {
        for (key, english) in connections::strings(d) {
            let text = strings.get(&key).unwrap_or_else(|| panic!("{EN} has no {key}: the Privacy screen shows it"));
            assert_eq!(text.as_str(), Some(english), "{EN}: {key} differs from the registry");
            wanted.insert(key);
        }
    }
    let stale: Vec<&String> = strings.keys().filter(|k| k.starts_with("privacy.conn.") && !wanted.contains(*k)).collect();
    assert!(stale.is_empty(), "{EN} has strings for destinations that no longer exist: {stale:?}");
}

/// Source files that open network connections, and the destinations they serve.
const CALLERS: &[(&str, &[&str])] = &[
    ("crates/khandaq-agent/src/selfupdate/fetch.rs", &["updates"]),
    ("crates/khandaq-agent/src/siem/syslog.rs", &["syslog"]),
    ("crates/khandaq-agent/src/webhook.rs", &["webhook"]),
    ("crates/khandaq-av/src/ioc.rs", &["abuse_ch"]),
    ("crates/khandaq-av/src/trust.rs", &["hashlookup"]),
    ("crates/khandaq-av/src/updater.rs", &["yara_forge"]),
    ("crates/khandaq-network/src/router.rs", &["upnp"]),
    ("crates/khandaq-remote/src/win.rs", &["dns"]),
    ("crates/khandaq-software/src/breach.rs", &["pwned_passwords", "hibp_account"]),
    ("crates/khandaq-software/src/drivers/data.rs", &["loldrivers"]),
    ("crates/khandaq-software/src/kev/feed.rs", &["kev"]),
    ("crates/khandaq-software/src/linux/osv/client.rs", &["osv"]),
    ("crates/khandaq-software/src/vulns/epss.rs", &["epss"]),
    ("crates/khandaq-software/src/vulns/nvd.rs", &["nvd"]),
];

/// Files that mention a network type without connecting anywhere of their
/// own, or that belong to the organisation fleet (a separate product).
const NOT_CALLERS: &[(&str, &str)] = &[
    ("crates/khandaq-agent/src/config.rs", "validates the proxy setting"),
    ("crates/khandaq-software/src/http.rs", "the shared HTTPS client; its callers are listed"),
    ("crates/khandaq-fleet/src/notify.rs", "the fleet server's own notifications, not the endpoint agent"),
    ("crates/khandaq-fleet-client/src/lib.rs", "the fleet client, which the agent does not use yet"),
    ("crates/khandaq-fleet-client/src/tls.rs", "the fleet client, which the agent does not use yet"),
];

const NETWORK: &[&str] = &["ureq::", "http::agent(", "updater::agent(", "UdpSocket", "TcpStream", "TcpListener", "to_socket_addrs"];

/// Web addresses in the code that are never fetched: links shown to people,
/// XML namespaces, placeholders.
const NEVER_FETCHED: &[(&str, &str)] = &[
    ("akhundbaba.af", "the publisher's website, shown as a link"),
    ("attack.mitre.org", "MITRE ATT&CK references in findings"),
    ("docs.kernel.org", "documentation links"),
    ("example.invalid", "simulated detections"),
    ("example.test", "placeholder"),
    ("fwupd.github.io", "documentation link"),
    ("host", "placeholder in an error message"),
    ("json.schemastore.org", "SARIF schema id in exports"),
    ("learn.microsoft.com", "documentation links"),
    ("man.openbsd.org", "documentation link"),
    ("man7.org", "documentation link"),
    ("nvd.nist.gov", "links to CVE pages"),
    ("osv.dev", "links to the OSV website"),
    ("schemas.xmlsoap.org", "SOAP XML namespace"),
    ("support.microsoft.com", "documentation links"),
    ("ubuntu.com", "links to Ubuntu security notices"),
    ("wiki.ubuntu.com", "documentation link"),
    ("www.al-khandaq.com", "the product website: docs, privacy and donation links shown to people"),
    ("www.apple.com", "plist DTD identifier"),
    ("www.first.org", "link to the EPSS website"),
];

/// Every `.rs` file under `crates/*/src`, up to its test module.
fn sources() -> Vec<(String, String)> {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let p = e.path();
            if p.is_dir() {
                walk(&p, out);
            } else if p.extension().is_some_and(|x| x == "rs") {
                out.push(p);
            }
        }
    }
    let root = root();
    let mut files = Vec::new();
    for krate in std::fs::read_dir(root.join("crates")).unwrap().flatten() {
        walk(&krate.path().join("src"), &mut files);
    }
    files.sort();
    files
        .into_iter()
        .map(|p| {
            let rel = p.strip_prefix(&root).unwrap().to_string_lossy().replace('\\', "/");
            let text = read(&p);
            let code = text.split("#[cfg(test)]").next().unwrap_or("").to_string();
            (rel, code)
        })
        .collect()
}

#[test]
fn every_network_caller_is_registered() {
    let files = sources();
    assert!(files.len() > 100, "found only {} source files", files.len());
    let mut unlisted = Vec::new();
    for (rel, code) in &files {
        let connects = code.lines().filter(|l| !l.trim_start().starts_with("//")).any(|l| NETWORK.iter().any(|n| l.contains(n)));
        let listed = CALLERS.iter().any(|(f, _)| f == rel) || NOT_CALLERS.iter().any(|(f, _)| f == rel);
        if connects && !listed {
            unlisted.push(rel.clone());
        }
    }
    assert!(unlisted.is_empty(), "these files open network connections but are not in the privacy registry's CALLERS: {unlisted:?}");
    for (file, ids) in CALLERS {
        assert!(files.iter().any(|(rel, _)| rel == file), "{file} no longer exists");
        for id in *ids {
            assert!(connections::find(id).is_some(), "{file}: no destination {id}");
        }
    }
}

#[test]
fn every_web_address_in_the_code_is_accounted_for() {
    let listed: BTreeSet<&str> = DESTINATIONS.iter().flat_map(|d| d.hosts.iter().copied()).collect();
    let mut unknown = BTreeSet::new();
    for (rel, code) in sources() {
        for line in code.lines().filter(|l| !l.trim_start().starts_with("//")) {
            for (i, _) in line.match_indices("://") {
                if !(line[..i].ends_with("https") || line[..i].ends_with("http")) {
                    continue;
                }
                let host: String = line[i + 3..].chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-').collect();
                if host.is_empty() || listed.contains(host.as_str()) || NEVER_FETCHED.iter().any(|(h, _)| *h == host) {
                    continue;
                }
                unknown.insert(format!("{host} ({rel})"));
            }
        }
    }
    assert!(
        unknown.is_empty(),
        "web addresses not in the privacy registry: {unknown:?}. Add a destination, or to NEVER_FETCHED if nothing connects there."
    );
}
