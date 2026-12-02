//! Known-bad indicators kept on the machine: no lookup leaves it.
//!
//! - **TLS certificate SHA-1s** from the abuse.ch SSL Blacklist (CC0). A file
//!   that carries one of these certificates (DER, as malware embeds its C&C
//!   certificate) is Malicious.
//! - **C&C IP addresses** from abuse.ch Feodo Tracker (CC0), kept for the
//!   network checks; they are shown in the antivirus state but do not match files.
//! - **File SHA-256s**: lists the customer adds (their own threat feeds,
//!   exports from services they hold a licence for) as `*.sha256` files in
//!   `iocs\` (`<sha256>[,<name>]` per line). No file-hash feed with a licence
//!   that allows a commercial product to ship it was found, so none is bundled.
//!
//! Both abuse.ch lists are bundled (`crates/khandaq-av/iocs/`, fetched
//! 2026-11-04; abuse.ch terms of use section 3.4 put them under CC0) and
//! `av.iocs.update` downloads fresh copies into `iocs\`. A downloaded copy
//! replaces the bundled one. The signed content channel planned for the
//! self-update replaces that download later; the file formats stay.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use khandaq_core::{
    Action, ActionMeta, ActionOutcome, ActionPlan, CheckContext, CheckError, Domain, ItemOutcome, PlanItem, Progress, Severity, Targets,
};
use khandaq_time::UtcTimestamp;
use serde::Serialize;
use sha1::Digest as _;

use crate::config;
use crate::engine::Detection;
use crate::rules::{Confidence, RuleInfo};

pub const BUNDLED_SSLBL: &str = include_str!("../iocs/sslbl.csv");
pub const BUNDLED_FEODO: &str = include_str!("../iocs/feodo.csv");

pub const SSLBL_URL: &str = "https://sslbl.abuse.ch/blacklist/sslblacklist.csv";
pub const FEODO_URL: &str = "https://feodotracker.abuse.ch/downloads/ipblocklist.csv";

/// Most certificate candidates checked in one file.
const MAX_CERTS_PER_FILE: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct C2Ip {
    pub ip: String,
    pub port: u16,
    pub malware: String,
}

/// Counts and provenance, for the antivirus state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct IocSummary {
    pub cert_sha1: usize,
    pub c2_ips: usize,
    pub file_sha256: usize,
    /// "bundled 2026-11-04" or "downloaded <time>" per list.
    pub sources: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct IocSet {
    cert_sha1: HashMap<[u8; 20], String>,
    /// Listed file hashes, as bytes, each with the list entry's label.
    /// Labels repeat (one family name for many hashes), so each distinct
    /// label is stored once. A 200,000-hash list costs about 14 MB this way
    /// against 40 MB with two strings per hash (`examples/ioc_mem.rs`).
    file_sha256: HashMap<[u8; 32], Arc<str>>,
    pub c2_ips: Vec<C2Ip>,
    pub summary: IocSummary,
    /// Changes whenever any list changes (part of the verdict-cache key).
    pub version: u32,
}

fn data_lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#'))
}

fn hex_bytes<const N: usize>(s: &str) -> Option<[u8; N]> {
    let s = s.trim();
    if s.len() != N * 2 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; N];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(s.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

fn hex20(s: &str) -> Option<[u8; 20]> {
    hex_bytes(s)
}

/// Adds `<sha256>[,<name>]` lines to `out` (as [`parse_sha256_list`]
/// reads them), sharing equal labels through `labels`.
fn add_sha256_list(out: &mut HashMap<[u8; 32], Arc<str>>, labels: &mut HashMap<String, Arc<str>>, text: &str, source: &str) {
    for l in data_lines(text) {
        let (h, name) = l.split_once(',').unwrap_or((l, ""));
        let Some(digest) = hex_bytes::<32>(h) else { continue };
        let name = name.trim();
        let label = if name.is_empty() { source.to_string() } else { format!("{name} ({source})") };
        let label = match labels.get(&label) {
            Some(shared) => Arc::clone(shared),
            None => {
                let shared: Arc<str> = Arc::from(label.as_str());
                labels.insert(label, Arc::clone(&shared));
                shared
            }
        };
        out.insert(digest, label);
    }
}

/// `sha1,reason` (bundled) or the raw SSLBL CSV `date,sha1,reason`.
pub fn parse_sslbl(text: &str) -> HashMap<[u8; 20], String> {
    data_lines(text)
        .filter_map(|l| {
            let cols: Vec<&str> = l.split(',').collect();
            let (sha, reason) = match cols.as_slice() {
                [sha, reason] => (*sha, *reason),
                [_, sha, reason, ..] => (*sha, *reason),
                _ => return None,
            };
            Some((hex20(sha)?, reason.trim().to_string()))
        })
        .collect()
}

/// `ip,port,malware` (bundled) or the raw Feodo CSV (quoted, six columns).
pub fn parse_feodo(text: &str) -> Vec<C2Ip> {
    data_lines(text)
        .filter_map(|l| {
            let cols: Vec<String> = l.split(',').map(|c| c.trim().trim_matches('"').to_string()).collect();
            let (ip, port, malware) = match cols.len() {
                3 => (&cols[0], &cols[1], &cols[2]),
                n if n >= 6 => (&cols[1], &cols[2], &cols[5]),
                _ => return None,
            };
            let _: std::net::IpAddr = ip.parse().ok()?;
            Some(C2Ip { ip: ip.clone(), port: port.parse().ok()?, malware: malware.clone() })
        })
        .collect()
}

/// `<sha256>[,<name>]` per line.
pub fn parse_sha256_list(text: &str, source: &str) -> HashMap<String, String> {
    data_lines(text)
        .filter_map(|l| {
            let (h, name) = l.split_once(',').unwrap_or((l, ""));
            let h = h.trim().to_ascii_lowercase();
            (h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit())).then(|| {
                let name = name.trim();
                (h, if name.is_empty() { source.to_string() } else { format!("{name} ({source})") })
            })
        })
        .collect()
}

impl IocSet {
    /// The bundled lists, replaced by downloaded copies in `dir`, plus the customer's `*.sha256` lists.
    pub fn load(dir: &Path) -> Self {
        Self::load_with(None, dir)
    }

    /// [`IocSet::load`] with the live content bundle's `iocs\` folder first:
    /// its lists replace the downloaded and bundled ones, and its `*.sha256`
    /// lists (CC0 hash lists) add to the customer's.
    pub fn load_with(content: Option<&Path>, dir: &Path) -> Self {
        let mut set = Self::default();
        let read = |name: &str| {
            content
                .and_then(|c| std::fs::read_to_string(c.join(name)).ok().map(|t| (t, "content bundle")))
                .or_else(|| std::fs::read_to_string(dir.join(name)).ok().map(|t| (t, "downloaded copy")))
        };
        let mut stamp: Vec<Vec<u8>> = Vec::new();

        let (ssl, ssl_src) = match read("sslbl.csv") {
            Some((t, from)) => (t, format!("SSL Blacklist: {from}")),
            None => (BUNDLED_SSLBL.to_string(), "SSL Blacklist: bundled 2026-11-04".to_string()),
        };
        set.cert_sha1 = parse_sslbl(&ssl);
        stamp.push(ssl.into_bytes());
        set.summary.sources.push(ssl_src);

        let (feodo, feodo_src) = match read("feodo.csv") {
            Some((t, from)) => (t, format!("Feodo Tracker: {from}")),
            None => (BUNDLED_FEODO.to_string(), "Feodo Tracker: bundled 2026-11-04".to_string()),
        };
        set.c2_ips = parse_feodo(&feodo);
        stamp.push(feodo.into_bytes());
        set.summary.sources.push(feodo_src);

        let mut labels = HashMap::new();
        for (folder, label) in content.map(|c| (c, "content bundle")).into_iter().chain([(dir, "customer list")]) {
            let Ok(rd) = std::fs::read_dir(folder) else { continue };
            let mut lists: Vec<_> = rd.flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "sha256")).collect();
            lists.sort();
            for p in lists {
                if let Ok(text) = std::fs::read_to_string(&p) {
                    let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                    add_sha256_list(&mut set.file_sha256, &mut labels, &text, &name);
                    set.summary.sources.push(format!("{name}: {label}"));
                    stamp.push(text.into_bytes());
                }
            }
        }
        set.summary.cert_sha1 = set.cert_sha1.len();
        set.summary.c2_ips = set.c2_ips.len();
        set.summary.file_sha256 = set.file_sha256.len();
        let parts: Vec<&[u8]> = stamp.iter().map(Vec::as_slice).collect();
        set.version = crate::cache::fnv1a(&parts);
        set
    }

    /// Lists for tests.
    pub fn from_parts(certs: HashMap<[u8; 20], String>, files: HashMap<String, String>) -> Self {
        let files = files.into_iter().filter_map(|(h, name)| Some((hex_bytes::<32>(&h)?, Arc::from(name.as_str())))).collect();
        let mut s = Self { cert_sha1: certs, file_sha256: files, ..Default::default() };
        s.summary.cert_sha1 = s.cert_sha1.len();
        s.summary.file_sha256 = s.file_sha256.len();
        s
    }

    pub fn file_hash(&self, sha256: &str) -> Option<Detection> {
        let name = self.file_sha256.get(&hex_bytes::<32>(sha256)?)?;
        Some(detection(
            "KQ_Known_Bad_File_Hash",
            &format!("SHA-256 is on the known-bad list {name}"),
            "customer threat list",
            "customer-provided",
        ))
    }

    /// Whether any certificate is listed (else nothing needs searching).
    pub fn has_certs(&self) -> bool {
        !self.cert_sha1.is_empty()
    }

    /// The detection for a certificate SHA-1 (hex) found by the scan worker.
    pub fn cert_sha1_hex(&self, hex: &str) -> Option<Detection> {
        let digest = hex20(hex)?;
        let reason = self.cert_sha1.get(&digest)?;
        Some(detection(
            "KQ_SSLBL_Certificate",
            &format!("carries the TLS certificate {}, listed by the abuse.ch SSL Blacklist as {reason}", hex.to_ascii_lowercase()),
            "abuse.ch SSL Blacklist (https://sslbl.abuse.ch)",
            "CC0-1.0",
        ))
    }

    /// A DER certificate inside `data` whose SHA-1 is on the SSL Blacklist.
    pub fn embedded_cert(&self, data: &[u8]) -> Option<Detection> {
        if self.cert_sha1.is_empty() {
            return None;
        }
        for cert in der_certificates(data).take(MAX_CERTS_PER_FILE) {
            let digest: [u8; 20] = sha1::Sha1::digest(cert).into();
            if let Some(reason) = self.cert_sha1.get(&digest) {
                let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
                return Some(detection(
                    "KQ_SSLBL_Certificate",
                    &format!("carries the TLS certificate {hex}, listed by the abuse.ch SSL Blacklist as {reason}"),
                    "abuse.ch SSL Blacklist (https://sslbl.abuse.ch)",
                    "CC0-1.0",
                ));
            }
        }
        None
    }
}

fn detection(rule: &str, description: &str, source: &str, license: &str) -> Detection {
    Detection {
        engine: "ioc".into(),
        info: RuleInfo {
            rule: rule.into(),
            namespace: "ioc".into(),
            severity: Severity::Critical,
            confidence: Confidence::Malicious,
            author: if license == "CC0-1.0" { "abuse.ch".into() } else { "customer".into() },
            source: source.into(),
            source_url: None,
            license: license.into(),
            description: Some(description.into()),
        },
        member: None,
    }
}

/// SHA-1 (hex) of every certificate candidate in `data`, at most
/// `MAX_CERTS_PER_FILE` (the worker sends these for container members).
pub fn certificate_sha1s(data: &[u8]) -> Vec<String> {
    der_certificates(data)
        .take(MAX_CERTS_PER_FILE)
        .map(|c| {
            let d: [u8; 20] = sha1::Sha1::digest(c).into();
            d.iter().map(|b| format!("{b:02x}")).collect()
        })
        .collect()
}

/// Byte ranges that look like DER X.509 certificates: `SEQUENCE` (long
/// form, 2-byte length) whose first element is again a `SEQUENCE` (the
/// TBSCertificate), within bounds.
pub fn der_certificates(data: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut i = 0usize;
    std::iter::from_fn(move || {
        while i + 8 <= data.len() {
            let at = i;
            i += 1;
            if data[at] != 0x30 || data[at + 1] != 0x82 || data[at + 4] != 0x30 || data[at + 5] != 0x82 {
                continue;
            }
            let len = usize::from(u16::from_be_bytes([data[at + 2], data[at + 3]]));
            let inner = usize::from(u16::from_be_bytes([data[at + 6], data[at + 7]]));
            if len < 200 || inner + 4 > len || at + 4 + len > data.len() {
                continue;
            }
            i = at + 4 + len;
            return Some(&data[at..at + 4 + len]);
        }
        None
    })
}

// ---------------------------------------------------------------------------

/// `av.iocs.update`: fresh copies of the SSL Blacklist and Feodo Tracker lists.
pub struct UpdateIocs {
    meta: ActionMeta,
}

impl UpdateIocs {
    pub fn new() -> Self {
        Self {
            meta: ActionMeta {
                id: "av.iocs.update",
                title: "Update known-bad lists",
                domain: Domain::Software,
                targets: Targets::ALL.with(Targets::MACOS),
                description: "Downloads the abuse.ch SSL Blacklist and Feodo Tracker lists (CC0) over HTTPS.",
                requires_admin: true,
                reversible: false,
            },
        }
    }
}

impl Default for UpdateIocs {
    fn default() -> Self {
        Self::new()
    }
}

impl Action for UpdateIocs {
    fn meta(&self) -> &ActionMeta {
        &self.meta
    }

    fn plan(&self, _ctx: &CheckContext, args: &BTreeMap<String, String>) -> Result<ActionPlan, CheckError> {
        let now = IocSet::load(&config::iocs_dir()).summary;
        Ok(ActionPlan {
            action_id: self.meta.id.into(),
            args: args.clone(),
            summary: "Download the latest SSL Blacklist and Feodo Tracker lists".into(),
            items: vec![
                PlanItem {
                    name: SSLBL_URL.into(),
                    from: Some(format!("{} certificates", now.cert_sha1)),
                    to: Some(config::iocs_dir().join("sslbl.csv").display().to_string()),
                },
                PlanItem {
                    name: FEODO_URL.into(),
                    from: Some(format!("{} addresses", now.c2_ips)),
                    to: Some(config::iocs_dir().join("feodo.csv").display().to_string()),
                },
            ],
            reboot_may_be_required: false,
            warnings: Vec::new(),
            planned_at: UtcTimestamp::now(),
        })
    }

    fn apply(
        &self,
        _ctx: &CheckContext,
        plan: &ActionPlan,
        approved_by: &str,
        progress: &dyn Fn(Progress),
        _cancelled: &dyn Fn() -> bool,
    ) -> Result<ActionOutcome, CheckError> {
        let started_at = UtcTimestamp::now();
        let agent = crate::updater::agent(Duration::from_secs(60));
        let dir = config::iocs_dir();
        let mut items = Vec::new();
        for (i, (url, file, parse)) in [(SSLBL_URL, "sslbl.csv", 0u8), (FEODO_URL, "feodo.csv", 1)].into_iter().enumerate() {
            progress(Progress { current: url.into(), done: i, total: 2 });
            let result = (|| -> Result<String, String> {
                let body = crate::updater::download(&agent, url)?;
                let text = String::from_utf8(body).map_err(|_| format!("{url}: not text"))?;
                let n = if parse == 0 { parse_sslbl(&text).len() } else { parse_feodo(&text).len() };
                if n == 0 {
                    return Err(format!("{url}: no entries; the format may have changed, kept the current list"));
                }
                std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
                let tmp = dir.join(format!("{file}.tmp"));
                std::fs::write(&tmp, &text).map_err(|e| e.to_string())?;
                std::fs::rename(&tmp, dir.join(file)).map_err(|e| e.to_string())?;
                Ok(format!("{n} entries"))
            })();
            items.push(match result {
                Ok(d) => ItemOutcome {
                    name: plan.items.get(i).map_or_else(|| url.to_string(), |p| p.name.clone()),
                    succeeded: true,
                    detail: Some(d),
                },
                Err(e) => ItemOutcome { name: url.into(), succeeded: false, detail: Some(e) },
            });
        }
        crate::engine::reload();
        Ok(ActionOutcome {
            action_id: self.meta.id.into(),
            status: ActionOutcome::status_from(&items),
            started_at,
            finished_at: UtcTimestamp::now(),
            items,
            reboot_required: false,
            approved_by: approved_by.into(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_lists_parse() {
        let dir = tempfile::tempdir().unwrap();
        let set = IocSet::load(dir.path());
        assert!(set.summary.cert_sha1 > 1000, "{:?}", set.summary);
        assert!(set.summary.c2_ips >= 1);
        assert_eq!(set.summary.file_sha256, 0);
        assert!(set.summary.sources[0].contains("bundled"));
    }

    #[test]
    fn raw_and_trimmed_formats() {
        let raw = "# Listingdate,SHA1,Listingreason\n2026-11-04 09:28:23,c68ff15755ee7bc3663259b23f74ae0519b2b809,PureLogsStealer C&C\nbad,line\n";
        assert_eq!(parse_sslbl(raw).len(), 1);
        assert_eq!(parse_sslbl("c68ff15755ee7bc3663259b23f74ae0519b2b809,X\n").len(), 1);
        let feodo = "\"first_seen_utc\",\"dst_ip\",\"dst_port\",\"c2_status\",\"last_online\",\"malware\"\n\"2022-06-04 21:24:53\",\"162.243.103.246\",\"8080\",\"offline\",\"2026-03-07\",\"Emotet\"\n";
        assert_eq!(parse_feodo(feodo), [C2Ip { ip: "162.243.103.246".into(), port: 8080, malware: "Emotet".into() }]);
        assert_eq!(parse_feodo("1.2.3.4,443,QakBot\n").len(), 1);
        let l = parse_sha256_list(&format!("{},Evil\n{}\nnot-a-hash\n", "A".repeat(64), "b".repeat(64)), "mine.sha256");
        assert_eq!(l.len(), 2);
        assert_eq!(l[&"a".repeat(64)], "Evil (mine.sha256)");
        // The engine's form reads the same lines: same hashes, same labels, one copy per label.
        let (mut set, mut labels) = (HashMap::new(), HashMap::new());
        let text = format!(
            "{},Evil
{}
{},Evil
not-a-hash
{}
",
            "A".repeat(64),
            "b".repeat(64),
            "c".repeat(64),
            "d".repeat(63)
        );
        add_sha256_list(&mut set, &mut labels, &text, "mine.sha256");
        assert_eq!(set.len(), 3);
        assert_eq!(&*set[&[0xaa; 32]], "Evil (mine.sha256)");
        assert_eq!(&*set[&[0xbb; 32]], "mine.sha256");
        assert!(Arc::ptr_eq(&set[&[0xaa; 32]], &set[&[0xcc; 32]]), "one copy of a repeated label");
    }

    #[test]
    fn matches_customer_hashes_and_embedded_certificates() {
        // A fake DER "certificate": SEQUENCE(len) { SEQUENCE(len) ... }.
        let mut cert = vec![0x30, 0x82, 0x01, 0x00, 0x30, 0x82, 0x00, 0xF0];
        cert.resize(4 + 0x100, 0xAB);
        let digest: [u8; 20] = sha1::Sha1::digest(&cert).into();
        let mut file = b"MZ....padding....".to_vec();
        file.extend_from_slice(&cert);
        file.extend_from_slice(b"tail");
        assert_eq!(der_certificates(&file).count(), 1);

        let set = IocSet::from_parts([(digest, "TestRAT C&C".to_string())].into(), [("c".repeat(64), "Evil".to_string())].into());
        let d = set.embedded_cert(&file).expect("certificate matches");
        assert_eq!(d.info.confidence, Confidence::Malicious);
        assert!(d.info.description.unwrap().contains("TestRAT C&C"));
        assert_eq!(d.info.license, "CC0-1.0");
        assert!(set.embedded_cert(b"no certificates here at all, just text").is_none());
        assert_eq!(set.file_hash(&"c".repeat(64)).unwrap().info.rule, "KQ_Known_Bad_File_Hash");
        assert!(set.file_hash(&"d".repeat(64)).is_none());
    }

    #[test]
    fn downloaded_copy_and_customer_lists_change_the_version() {
        let dir = tempfile::tempdir().unwrap();
        let v0 = IocSet::load(dir.path()).version;
        std::fs::write(dir.path().join("mine.sha256"), "e".repeat(64)).unwrap();
        let s = IocSet::load(dir.path());
        assert_ne!(s.version, v0);
        assert!(s.file_hash(&"e".repeat(64)).is_some());
        std::fs::write(dir.path().join("sslbl.csv"), "c68ff15755ee7bc3663259b23f74ae0519b2b809,Only\n").unwrap();
        let s = IocSet::load(dir.path());
        assert_eq!(s.summary.cert_sha1, 1);
        assert!(s.summary.sources[0].contains("downloaded"));
    }
}
