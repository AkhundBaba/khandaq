//! Rule metadata: who wrote a rule, where it came from, under which licence,
//! and how severe a match is.
//!
//! Some rule licences (notably the Detection Rule License 1.1 used by
//! signature-base and SEKOIA) require crediting the rule author wherever a
//! match is shown, so every detection carries `rule`, `rule_source`,
//! `rule_author` and `rule_license` (see [`RuleInfo`]).
//!
//! YARA Forge packs concatenate many repositories into one file. Each
//! repository's rules follow a header comment naming the repository, its URL
//! and its licence; [`split_forge`] reads those headers so a match can be
//! traced back to its repository and licence, and [`filter_forge`] drops
//! repositories whose licence the configuration does not allow.

use std::collections::HashMap;
use std::sync::Arc;

use khandaq_core::Severity;
use serde::{Deserialize, Serialize};

/// Namespace of the bundled starter pack.
pub const STARTER_NAMESPACE: &str = "khandaq";
/// Namespace of a downloaded YARA Forge pack.
pub const FORGE_NAMESPACE: &str = "forge";

/// Al-Khandaq's own rules (Akhund Baba, GPL-3.0-only; see `rules/LICENSE`),
/// one file per area, compiled into the [`STARTER_NAMESPACE`] namespace.
/// Stored scrambled ([`crate::hidden`]); read them through [`own_rules`].
const OWN_RULES: &[(&str, &[u8])] = &[
    ("khandaq-starter.yar", crate::hidden!("../rules/khandaq-starter.yar")),
    ("khandaq-pe.yar", crate::hidden!("../rules/khandaq-pe.yar")),
    ("khandaq-scripts.yar", crate::hidden!("../rules/khandaq-scripts.yar")),
    ("khandaq-threats.yar", crate::hidden!("../rules/khandaq-threats.yar")),
    ("khandaq-documents.yar", crate::hidden!("../rules/khandaq-documents.yar")),
];

/// Al-Khandaq's own rules as (file name, rule text).
pub fn own_rules() -> &'static [(&'static str, String)] {
    static RULES: std::sync::OnceLock<Vec<(&'static str, String)>> = std::sync::OnceLock::new();
    RULES.get_or_init(|| OWN_RULES.iter().map(|(name, data)| (*name, crate::hidden::reveal(data))).collect())
}

/// Where a group of rules came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSource {
    /// "Signature Base", "Al-Khandaq starter pack".
    pub name: String,
    pub url: String,
    /// Short licence name: "DRL-1.1", "MIT", "Proprietary", "unspecified".
    pub license: String,
}

impl RuleSource {
    pub fn starter() -> Self {
        Self { name: "Al-Khandaq rules (bundled, crates/khandaq-av/rules)".into(), url: String::new(), license: "GPL-3.0-only".into() }
    }

    pub fn label(&self) -> String {
        if self.url.is_empty() { self.name.clone() } else { format!("{} ({})", self.name, self.url) }
    }
}

/// A metadata value, decoupled from yara-x so mapping is testable (and so
/// the scan worker can send it).
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum Meta {
    Str(String),
    Int(i64),
    Other(String),
}

impl Meta {
    fn as_str(&self) -> Option<&str> {
        match self {
            Meta::Str(s) => Some(s),
            _ => None,
        }
    }
}

/// Everything shown to the user about a matching rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleInfo {
    pub rule: String,
    pub namespace: String,
    pub severity: Severity,
    pub author: String,
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_url: Option<String>,
    pub license: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// How sure the rule is. Older records (before tiers) read as Malicious,
    /// which is what every match used to mean.
    #[serde(default)]
    pub confidence: Confidence,
}

/// How sure a detection is, which decides what happens next:
/// Malicious is quarantined on its own (real-time and scheduled scans),
/// Suspicious waits for a person, PUA is a note.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    /// Potentially unwanted: adware, bundlers, hacking tools.
    Pua,
    /// A heuristic or a low-score rule: worth a look, not proof.
    Suspicious,
    /// A specific malware rule, a known-bad hash or a confirmed detection.
    #[default]
    Malicious,
}

impl Confidence {
    pub fn as_str(self) -> &'static str {
        match self {
            Confidence::Pua => "pua",
            Confidence::Suspicious => "suspicious",
            Confidence::Malicious => "malicious",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "malicious" | "malware" | "high" => Some(Confidence::Malicious),
            "suspicious" | "heuristic" | "medium" => Some(Confidence::Suspicious),
            "pua" | "pup" | "unwanted" | "hacktool" | "low" => Some(Confidence::Pua),
            _ => None,
        }
    }
}

/// Tier and severity of a matching rule.
///
/// - A `confidence` (or `tier`) meta decides the tier when present.
/// - Otherwise names marking hacking tools or unwanted software (`HKTL`,
///   `PUA`, `Adware`, `RemoteAdmin`) are PUA, and the 0–100 `score` most of
///   YARA Forge carries decides: 80 and above Malicious, 60–79 Suspicious,
///   below 60 PUA. Without a score, `severity = "critical"` is Malicious and
///   anything else Suspicious.
/// - Severity follows the tier: Malicious is High (Critical with
///   `severity = "critical"` or a score of 90+), Suspicious Medium, PUA Low.
pub fn tier_of(rule: &str, severity: Option<&str>, confidence: Option<&str>, score: Option<i64>) -> (Confidence, Severity) {
    let critical = severity.is_some_and(|s| s.eq_ignore_ascii_case("critical"));
    let upper = rule.to_ascii_uppercase();
    let pua_name = ["HKTL", "PUA", "ADWARE", "REMOTEADMIN", "_RAT_TOOL", "GRAYWARE"].iter().any(|w| upper.contains(w));
    let tier = confidence.and_then(Confidence::parse).unwrap_or(if pua_name {
        Confidence::Pua
    } else {
        match score {
            Some(s) if s >= 80 => Confidence::Malicious,
            Some(s) if s >= 60 => Confidence::Suspicious,
            Some(_) => Confidence::Pua,
            None if critical => Confidence::Malicious,
            None => Confidence::Suspicious,
        }
    });
    let severity = match tier {
        Confidence::Malicious if critical || score.is_some_and(|s| s >= 90) => Severity::Critical,
        Confidence::Malicious => Severity::High,
        Confidence::Suspicious => Severity::Medium,
        Confidence::Pua => Severity::Low,
    };
    (tier, severity)
}

/// Rule identifier -> the repository it came from (for Forge packs).
pub type SourceIndex = HashMap<String, Arc<RuleSource>>;

/// Maps a matching rule's metadata to what a detection shows.
pub fn rule_info(rule: &str, namespace: &str, meta: &[(String, Meta)], sources: &SourceIndex) -> RuleInfo {
    let get = |key: &str| meta.iter().find(|(k, _)| k == key).map(|(_, v)| v);
    let get_str = |key: &str| get(key).and_then(Meta::as_str).map(str::trim).filter(|s| !s.is_empty());
    let score = match get("score") {
        Some(Meta::Int(i)) => Some(*i),
        Some(Meta::Str(s)) => s.trim().parse().ok(),
        _ => None,
    };
    let source = if namespace == STARTER_NAMESPACE { Some(Arc::new(RuleSource::starter())) } else { sources.get(rule).cloned() };
    let license = get_str("license")
        .map(short_license)
        .or_else(|| source.as_ref().map(|s| s.license.clone()))
        .unwrap_or_else(|| "unspecified".into());
    let (confidence, severity) = tier_of(rule, get_str("severity"), get_str("confidence").or_else(|| get_str("tier")), score);
    RuleInfo {
        rule: rule.to_string(),
        namespace: namespace.to_string(),
        severity,
        confidence,
        author: get_str("author").unwrap_or("unknown").to_string(),
        source: source.map(|s| s.label()).unwrap_or_else(|| format!("rule namespace {namespace}")),
        source_url: get_str("source_url").map(String::from),
        license,
        description: get_str("description").map(String::from),
    }
}

/// Licence families that matter for what we may ship or run by default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LicenseClass {
    /// MIT, Apache, BSD, CC BY, DRL (attribution required, which we always give).
    Permissive,
    /// GPL / AGPL / LGPL.
    Copyleft,
    /// CC BY-NC and similar.
    NonCommercial,
    /// No licence or "all rights reserved"-style notices.
    Unspecified,
}

/// Normalises a licence statement to a short name.
pub fn short_license(text: &str) -> String {
    let t = text.to_ascii_lowercase();
    let name = if t.contains("detection rule license") || t.contains("drl") {
        "DRL-1.1"
    } else if t.contains("by-nc") || t.contains("by nc") || t.contains("noncommercial") || t.contains("non-commercial") {
        "CC-BY-NC"
    } else if t.trim() == "gpl-3.0-only" {
        "GPL-3.0-only"
    } else if t.contains("affero") || t.contains("agpl") {
        "AGPL"
    } else if t.contains("lesser general public") || t.contains("lgpl") {
        "LGPL"
    } else if t.contains("general public license") || t.contains("gpl") || t.contains("cuckoo foundation") {
        // CAPE / Cuckoo Sandbox signatures are GPL-3.0.
        "GPL"
    } else if t.contains("by-sa") || t.contains("by sa") || t.contains("sharealike") {
        // Share-alike: like copyleft, off unless allowed (Malpedia since 2026-11).
        "CC-BY-SA"
    } else if t.contains("cc by") || t.contains("cc-by") || t.contains("creative commons attribution") {
        "CC-BY-4.0"
    } else if t.contains("apache") {
        "Apache-2.0"
    } else if t.contains("bsd 2") || t.contains("bsd-2") {
        "BSD-2-Clause"
    } else if t.contains("bsd") {
        "BSD-3-Clause"
    } else if t.contains("mit license") || t.trim() == "mit" {
        "MIT"
    } else if t.trim() == "proprietary" {
        // Al-Khandaq's own starter pack (Akhund Baba).
        "Proprietary"
    } else if t.contains("no license set") || t.trim().is_empty() {
        "unspecified"
    } else {
        "custom (see source)"
    };
    name.to_string()
}

pub fn classify(short: &str) -> LicenseClass {
    match short {
        "GPL" | "GPL-3.0-only" | "AGPL" | "LGPL" | "CC-BY-SA" => LicenseClass::Copyleft,
        "CC-BY-NC" => LicenseClass::NonCommercial,
        // Legacy proprietary labels are retained for existing metadata; external
        // rules claiming them remain unclassified and are filtered by default.
        "unspecified" | "custom (see source)" | "Proprietary" => LicenseClass::Unspecified,
        _ => LicenseClass::Permissive,
    }
}

/// One repository's section of a Forge pack.
#[derive(Debug, Clone, PartialEq)]
pub struct ForgeBlock<'a> {
    pub source: RuleSource,
    /// Header comment plus rules, verbatim.
    pub text: &'a str,
    pub rules: Vec<String>,
}

/// Splits a Forge pack into its preamble (package header, `import`s) and
/// per-repository blocks.
pub fn split_forge(text: &str) -> (&str, Vec<ForgeBlock<'_>>) {
    // Byte offsets of each block's opening "/*" line.
    let mut starts = Vec::new();
    let mut offset = 0;
    let mut prev: Option<(usize, &str)> = None;
    for line in text.split_inclusive('\n') {
        if line.trim() == "* YARA Rule Set"
            && let Some((at, p)) = prev
            && p.trim() == "/*"
        {
            starts.push(at);
        }
        prev = Some((offset, line));
        offset += line.len();
    }
    let preamble = &text[..starts.first().copied().unwrap_or(text.len())];
    let blocks = starts
        .iter()
        .enumerate()
        .map(|(i, &start)| {
            let end = starts.get(i + 1).copied().unwrap_or(text.len());
            parse_block(&text[start..end])
        })
        .collect();
    (preamble, blocks)
}

fn parse_block(text: &str) -> ForgeBlock<'_> {
    let header_end = text.find("*/").unwrap_or(text.len());
    let mut name = String::new();
    let mut url = String::new();
    let mut license_line = None;
    let mut in_license = false;
    for line in text[..header_end].lines() {
        let l = line.trim().trim_start_matches('*').trim();
        if let Some(v) = l.strip_prefix("Repository Name:") {
            name = v.trim().to_string();
        } else if let Some(v) = l.strip_prefix("Repository:") {
            url = v.trim().to_string();
        } else if l == "LICENSE" {
            in_license = true;
        } else if in_license && license_line.is_none() && !l.is_empty() {
            license_line = Some(l.trim_start_matches('#').trim().to_string());
        }
    }
    let mut license = short_license(license_line.as_deref().unwrap_or(""));
    // Malpedia's rules say "NO LICENSE SET" in the header but carry
    // `malpedia_license = "CC BY-NC-SA 4.0"` per rule.
    if license == "unspecified"
        && let Some(per_rule) = text.lines().find_map(|l| l.trim().strip_prefix("malpedia_license = \""))
    {
        license = short_license(per_rule.trim_end_matches('"'));
    }
    let rules = text[header_end..].lines().filter_map(rule_name).collect();
    ForgeBlock { source: RuleSource { name, url, license }, text, rules }
}

/// `rule NAME`, `private rule NAME : TAG` -> NAME.
fn rule_name(line: &str) -> Option<String> {
    let mut rest = line;
    while let Some(r) = rest.strip_prefix("private ").or_else(|| rest.strip_prefix("global ")) {
        rest = r.trim_start();
    }
    let rest = rest.strip_prefix("rule ")?.trim_start();
    let name: String = rest.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
    (!name.is_empty()).then_some(name)
}

/// `(rule, author)` for every rule in `text` that has an `author` meta.
pub fn rule_authors(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut current: Option<String> = None;
    for line in text.lines() {
        if let Some(name) = rule_name(line) {
            current = Some(name);
        } else if let Some(v) = line.trim().strip_prefix("author = \"")
            && let Some(name) = current.take()
        {
            out.push((name, v.trim_end().trim_end_matches('"').to_string()));
        }
    }
    out
}

/// What [`filter_forge`] kept and dropped.
#[derive(Debug, Clone, Default)]
pub struct Filtered {
    pub text: String,
    pub index: SourceIndex,
    pub kept: Vec<(RuleSource, usize)>,
    pub dropped: Vec<(RuleSource, usize)>,
}

impl Filtered {
    pub fn rule_count(&self) -> usize {
        self.kept.iter().map(|(_, n)| n).sum()
    }
}

/// Keeps the repositories whose licence class is allowed; builds the
/// rule -> source index for the rest.
pub fn filter_forge(text: &str, allow_copyleft: bool, allow_noncommercial: bool, allow_unspecified: bool) -> Filtered {
    let (preamble, blocks) = split_forge(text);
    let mut out = Filtered { text: preamble.to_string(), ..Default::default() };
    for block in blocks {
        let allowed = match classify(&block.source.license) {
            LicenseClass::Copyleft => allow_copyleft,
            LicenseClass::NonCommercial => allow_noncommercial,
            LicenseClass::Unspecified => allow_unspecified,
            LicenseClass::Permissive => true,
        };
        if allowed {
            let source = Arc::new(block.source.clone());
            for rule in &block.rules {
                out.index.insert(rule.clone(), Arc::clone(&source));
            }
            out.text.push_str(block.text);
            out.kept.push((block.source, block.rules.len()));
        } else {
            out.dropped.push((block.source, block.rules.len()));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const FORGE: &str = "/*\n * YARA-Forge YARA Rule Package\n */\n\nimport \"pe\"\n\n\
/*\n * YARA Rule Set\n * Repository Name: Signature Base\n * Repository: https://github.com/Neo23x0/signature-base\n *\n * LICENSE\n * \n * # Detection Rule License (DRL) 1.1\n */\n\
rule SIGNATURE_BASE_Test_A : FILE\n{\n\tmeta:\n\t\tauthor = \"Florian Roth\"\n\tcondition:\n\t\ttrue\n}\n\
private rule SIGNATURE_BASE_Helper\n{\n\tcondition:\n\t\tfalse\n}\n\n\
/*\n * YARA Rule Set\n * Repository Name: CAPE\n * Repository: https://github.com/kevoreilly/CAPEv2\n *\n * LICENSE\n *\n * Cuckoo Sandbox is copyrighted by the Cuckoo Foundation and is licensed\n */\n\
rule CAPE_X\n{\n\tcondition:\n\t\tfalse\n}\n\
/*\n * YARA Rule Set\n * Repository Name: Malpedia\n * Repository: https://malpedia.caad.fkie.fraunhofer.de/\n *\n * LICENSE\n *\n * NO LICENSE SET\n */\n\
rule MALPEDIA_Y\n{\n\tmeta:\n\t\tmalpedia_license = \"CC BY-NC-SA 4.0\"\n\tcondition:\n\t\tfalse\n}\n";

    #[test]
    fn splits_forge_pack_by_repository() {
        let (preamble, blocks) = split_forge(FORGE);
        assert!(preamble.contains("import \"pe\""));
        assert_eq!(blocks.len(), 3);
        assert_eq!(blocks[0].source.name, "Signature Base");
        assert_eq!(blocks[0].source.url, "https://github.com/Neo23x0/signature-base");
        assert_eq!(blocks[0].source.license, "DRL-1.1");
        assert_eq!(blocks[0].rules, ["SIGNATURE_BASE_Test_A", "SIGNATURE_BASE_Helper"]);
        assert_eq!(blocks[1].source.license, "GPL");
        assert_eq!(blocks[2].source.license, "CC-BY-NC");
    }

    #[test]
    fn filter_drops_copyleft_and_noncommercial_by_default() {
        let f = filter_forge(FORGE, false, false, false);
        assert_eq!(f.kept.len(), 1);
        assert_eq!(f.dropped.len(), 2);
        assert!(f.text.contains("import \"pe\""));
        assert!(f.text.contains("SIGNATURE_BASE_Test_A"));
        assert!(!f.text.contains("CAPE_X"));
        assert_eq!(f.index["SIGNATURE_BASE_Test_A"].license, "DRL-1.1");
        assert_eq!(filter_forge(FORGE, true, true, true).rule_count(), 4);
        assert_eq!(rule_authors(FORGE), [("SIGNATURE_BASE_Test_A".to_string(), "Florian Roth".to_string())]);
    }

    #[test]
    fn maps_rule_metadata_to_attribution() {
        let (_, blocks) = split_forge(FORGE);
        let src = Arc::new(blocks[0].source.clone());
        let index: SourceIndex = [("SIGNATURE_BASE_Test_A".to_string(), src)].into();
        let meta = vec![
            ("author".to_string(), Meta::Str("Florian Roth".into())),
            ("score".to_string(), Meta::Int(75)),
            ("source_url".to_string(), Meta::Str("https://github.com/Neo23x0/signature-base/blob/x/a.yar#L1".into())),
        ];
        let info = rule_info("SIGNATURE_BASE_Test_A", FORGE_NAMESPACE, &meta, &index);
        assert_eq!(info.author, "Florian Roth");
        assert_eq!(info.license, "DRL-1.1");
        assert_eq!(info.severity, Severity::Medium, "score 75 is Suspicious");
        assert_eq!(info.source, "Signature Base (https://github.com/Neo23x0/signature-base)");
        assert!(info.source_url.is_some());

        // Per-rule licence wins over the repository's.
        let meta = vec![("license".to_string(), Meta::Str("MIT".into())), ("score".to_string(), Meta::Int(95))];
        let info = rule_info("SIGNATURE_BASE_Test_A", FORGE_NAMESPACE, &meta, &index);
        assert_eq!(info.license, "MIT");
        assert_eq!(info.severity, Severity::Critical);
        assert_eq!(info.author, "unknown");

        let info = rule_info("KQ_X", STARTER_NAMESPACE, &[], &SourceIndex::new());
        assert_eq!(info.license, "GPL-3.0-only");
        assert!(info.source.starts_with("Al-Khandaq rules"));
    }

    #[test]
    fn tier_mapping() {
        use Confidence::*;
        assert_eq!(tier_of("KQ_EICAR", Some("Critical"), Some("malicious"), None), (Malicious, Severity::Critical));
        assert_eq!(tier_of("KQ_X", Some("high"), Some("suspicious"), Some(100)), (Suspicious, Severity::Medium), "meta wins");
        assert_eq!(tier_of("SIGNATURE_BASE_X", None, None, Some(95)), (Malicious, Severity::Critical));
        assert_eq!(tier_of("SIGNATURE_BASE_X", None, None, Some(85)), (Malicious, Severity::High));
        assert_eq!(tier_of("SIGNATURE_BASE_X", None, None, Some(75)), (Suspicious, Severity::Medium));
        assert_eq!(tier_of("SIGNATURE_BASE_X", None, None, Some(40)), (Pua, Severity::Low));
        assert_eq!(tier_of("SIGNATURE_BASE_HKTL_Mimikatz", None, None, Some(90)), (Pua, Severity::Low), "hacking tools are PUA");
        assert_eq!(tier_of("X", None, None, None), (Suspicious, Severity::Medium));
        assert_eq!(tier_of("X", Some("critical"), None, None), (Malicious, Severity::Critical));
        // Records written before tiers existed read as Malicious.
        let old: RuleInfo =
            serde_json::from_str(r#"{"rule":"r","namespace":"n","severity":"high","author":"a","source":"s","license":"MIT"}"#).unwrap();
        assert_eq!(old.confidence, Malicious);
    }

    #[test]
    fn licence_names() {
        assert_eq!(short_license("Detection Rule License 1.1 https://github.com/Neo23x0/signature-base/blob/master/LICENSE"), "DRL-1.1");
        assert_eq!(short_license("BSD 2-Clause License"), "BSD-2-Clause");
        assert_eq!(short_license("Apache License"), "Apache-2.0");
        assert_eq!(short_license("GNU GENERAL PUBLIC LICENSE"), "GPL");
        assert_eq!(short_license("CC BY 4.0"), "CC-BY-4.0");
        assert_eq!(short_license("CC BY-SA 4.0"), "CC-BY-SA");
        assert_eq!(classify("CC-BY-SA"), LicenseClass::Copyleft);
        assert_eq!(short_license("CC BY-NC-SA 4.0"), "CC-BY-NC");
        assert_eq!(short_license("MIT License"), "MIT");
        assert_eq!(short_license("Copyright 2022 by Volexity, Inc."), "custom (see source)");
        assert_eq!(classify("GPL"), LicenseClass::Copyleft);
    }
}
