//! `av.rules.update`: the pinned YARA Forge "core" rule pack, now only the
//! fallback for machines without a signed content bundle.
//!
//! Rules normally arrive daily in the signed content bundle ([`crate::content`]);
//! while one is active, this action has nothing to do and says so. Without
//! one (no content key pinned yet, or the content channel unreachable for a
//! long time), it installs the release tag and SHA-256 pinned in this file:
//! download over HTTPS (ureq + rustls, OS trust store), check the SHA-256
//! against both GitHub's published digest and the pinned value, test-compile
//! with YARA-X, and only then install into `rules\` with a manifest and an
//! attribution index (each rule's author, source repository and licence).
//!
//! Licence filtering happens when the rules are loaded, per `av.json`, so
//! changing the setting does not need a new download.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use khandaq_core::{
    Action, ActionMeta, ActionOutcome, ActionPlan, Check, CheckContext, CheckError, CheckMeta, Domain, Finding, ItemOutcome, PlanItem,
    Progress, Severity, Targets,
};
use khandaq_time::UtcTimestamp;
use serde::{Deserialize, Serialize};

use crate::config::{self, AvConfig};
use crate::rules;

pub const REPO: &str = "YARAHQ/yara-forge";
pub const ASSET: &str = "yara-forge-rules-core.zip";
pub const PINNED_TAG: &str = "20261108";
pub const PINNED_SHA256: &str = "9a01ef66c573991036cbd2e805f59d5b5e8ca3a56375e567b6a3433855f74707";
/// The pack is ~1.7 MB; anything far larger is not what we pinned.
const MAX_ZIP: u64 = 32 * 1024 * 1024;
const MAX_RULES_TEXT: u64 = 64 * 1024 * 1024;

/// Plain rules text, as packs from 1.0.2 and earlier stored it. Only read
/// now, for a pack an older version installed; [`install_pack`] removes it.
const RULES_FILE: &str = "yara-rules-core.yar";
/// The rules text as stored now: see [`encode_rules`].
const RULES_FILE_ENCODED: &str = "yara-rules-core.kqr";
const MANIFEST_FILE: &str = "manifest.json";
const ATTRIBUTION_FILE: &str = "attribution.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackManifest {
    pub name: String,
    pub tag: String,
    pub url: String,
    pub sha256: String,
    pub installed_at: UtcTimestamp,
    /// Rules in the pack, before licence filtering.
    pub rule_count: usize,
    pub sources: Vec<SourceSummary>,
    /// When the rules were published (content bundles: the manifest's
    /// `issued_at`). The Forge fallback dates itself by its tag instead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub released_at: Option<UtcTimestamp>,
}

/// [`PackManifest::name`] of rules that came in a content bundle.
pub const CONTENT_PACK: &str = "Al-Khandaq content";

impl PackManifest {
    pub fn from_content(&self) -> bool {
        self.name == CONTENT_PACK
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceSummary {
    pub name: String,
    pub url: String,
    pub license: String,
    pub rules: usize,
}

/// One rule's attribution, as written to `attribution.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attribution {
    pub rule: String,
    pub author: String,
    pub source: String,
    pub source_url: String,
    pub license: String,
}

/// The installed pack and its rules text, if any.
pub fn installed(dir: &Path) -> Option<(PackManifest, String)> {
    let manifest: PackManifest = serde_json::from_slice(&fs::read(dir.join(MANIFEST_FILE)).ok()?).ok()?;
    let text = match fs::read(dir.join(RULES_FILE_ENCODED)) {
        Ok(bytes) => match decode_rules(&bytes) {
            Ok(text) => text,
            Err(e) => {
                tracing::warn!(dir = %dir.display(), "installed rules are unusable: {e}");
                return None;
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => fs::read_to_string(dir.join(RULES_FILE)).ok()?,
        Err(_) => return None,
    };
    Some((manifest, text))
}

/// First bytes of a [`RULES_FILE_ENCODED`] file.
pub const RULES_MAGIC: &[u8; 8] = b"KQRULES1";

/// The keystream [`encode_rules`] XORs with: xorshift64*, fixed seed.
fn rules_keystream() -> impl Iterator<Item = u8> {
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    std::iter::repeat_with(move || {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        state.wrapping_mul(0x2545_F491_4F6C_DD1D).to_le_bytes()
    })
    .flatten()
}

/// Rules text as it is kept on disk: the magic, the SHA-256 of the text,
/// then the text XORed with a fixed keystream.
///
/// This is not secrecy (the key is in every copy of the program): YARA rule
/// text quotes the malware it detects, and Microsoft Defender quarantines
/// such a file as malware (`Trojan:Python/RemoteShellExec.Z!MTB` for the
/// Forge core set). It also blocks opening it at all (error 225), even for
/// metadata, which stopped setup's data-folder walk. Antivirus products
/// unpack zip and gzip, so compression would not avoid it. The text is
/// decoded only in memory, and the hash catches a damaged file.
pub fn encode_rules(text: &str) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    let mut out = Vec::with_capacity(RULES_MAGIC.len() + 32 + text.len());
    out.extend_from_slice(RULES_MAGIC);
    out.extend_from_slice(&Sha256::digest(text.as_bytes()));
    out.extend(text.bytes().zip(rules_keystream()).map(|(b, k)| b ^ k));
    out
}

/// The text [`encode_rules`] stored, checked against its hash.
pub fn decode_rules(bytes: &[u8]) -> Result<String, String> {
    use sha2::{Digest, Sha256};
    let rest = bytes.strip_prefix(RULES_MAGIC.as_slice()).ok_or("not an Al-Khandaq rules file")?;
    if rest.len() < 32 {
        return Err("the rules file is truncated".into());
    }
    let (want, body) = rest.split_at(32);
    let plain: Vec<u8> = body.iter().zip(rules_keystream()).map(|(b, k)| b ^ k).collect();
    if Sha256::digest(&plain).as_slice() != want {
        return Err("the rules file is damaged (SHA-256 mismatch)".into());
    }
    String::from_utf8(plain).map_err(|_| "the rules are not UTF-8".to_string())
}

// The installed pack is the pinned release, byte for byte.
fn is_current(m: Option<&PackManifest>) -> bool {
    m.is_some_and(|m| m.tag == PINNED_TAG && m.sha256.eq_ignore_ascii_case(PINNED_SHA256))
}

fn download_url(tag: &str) -> String {
    format!("https://github.com/{REPO}/releases/download/{tag}/{ASSET}")
}

/// Checks the downloaded zip's SHA-256 against the release's published
/// digest (`sha256:<hex>`) and, for the pinned tag, the pinned value.
pub fn verify_digest(computed: &str, release_digest: Option<&str>, tag: &str) -> Result<(), String> {
    let published =
        release_digest.and_then(|d| d.strip_prefix("sha256:")).ok_or("the release does not publish a SHA-256 digest for the rule pack")?;
    if !published.eq_ignore_ascii_case(computed) {
        return Err(format!("SHA-256 mismatch: downloaded {computed}, release says {published}"));
    }
    if tag == PINNED_TAG && !PINNED_SHA256.eq_ignore_ascii_case(computed) {
        return Err(format!("SHA-256 mismatch: downloaded {computed}, pinned {PINNED_SHA256}"));
    }
    Ok(())
}

/// Release metadata for one asset, from the GitHub API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseAsset {
    pub digest: Option<String>,
    pub size: u64,
}

pub fn parse_release(json: &str, asset: &str) -> Result<ReleaseAsset, String> {
    let v: serde_json::Value = serde_json::from_str(json).map_err(|e| format!("release metadata: {e}"))?;
    let a = v
        .get("assets")
        .and_then(|a| a.as_array())
        .and_then(|list| list.iter().find(|a| a.get("name").and_then(|n| n.as_str()) == Some(asset)))
        .ok_or_else(|| format!("release has no asset {asset}"))?;
    Ok(ReleaseAsset {
        digest: a.get("digest").and_then(|d| d.as_str()).map(String::from),
        size: a.get("size").and_then(|s| s.as_u64()).unwrap_or(0),
    })
}

pub(crate) fn agent(timeout: Duration) -> ureq::Agent {
    // ring has no post-quantum key exchange; moving to aws-lc-rs is tracked separately (planned change)
    #[allow(deprecated)]
    let tls = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .root_certs(ureq::tls::RootCerts::PlatformVerifier)
        .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .build();
    ureq::Agent::config_builder()
        .tls_config(tls)
        .timeout_global(Some(timeout))
        .https_only(true)
        .user_agent(concat!("khandaq/", env!("CARGO_PKG_VERSION")))
        .build()
        .into()
}

fn fetch_release(agent: &ureq::Agent, tag: &str) -> Result<ReleaseAsset, String> {
    let url = format!("https://api.github.com/repos/{REPO}/releases/tags/{tag}");
    let mut resp = agent.get(&url).header("Accept", "application/vnd.github+json").call().map_err(|e| format!("{url}: {e}"))?;
    let body = resp.body_mut().with_config().limit(4 * 1024 * 1024).read_to_string().map_err(|e| format!("{url}: {e}"))?;
    parse_release(&body, ASSET)
}

pub(crate) fn download(agent: &ureq::Agent, url: &str) -> Result<Vec<u8>, String> {
    let mut resp = agent.get(url).call().map_err(|e| format!("{url}: {e}"))?;
    resp.body_mut().with_config().limit(MAX_ZIP).read_to_vec().map_err(|e| format!("{url}: {e}"))
}

/// The `.yar` file inside the Forge zip.
pub fn extract_rules(zip_bytes: &[u8]) -> Result<String, String> {
    let mut zip = zip::ZipArchive::new(std::io::Cursor::new(zip_bytes)).map_err(|e| format!("rule pack zip: {e}"))?;
    let name = zip
        .file_names()
        .filter_map(Result::ok)
        .find(|n| n.ends_with(".yar") && !n.contains(".."))
        .map(|n| n.into_owned())
        .ok_or("rule pack zip holds no .yar file")?;
    let entry = zip.by_name(&name).map_err(|e| e.to_string())?;
    let mut text = String::new();
    entry.take(MAX_RULES_TEXT).read_to_string(&mut text).map_err(|e| format!("{name}: {e}"))?;
    Ok(text)
}

/// Test-compiles a pack on its own; returns the number of rules.
pub fn validate(text: &str) -> Result<usize, String> {
    let mut c = yara_x::Compiler::new();
    c.relaxed_re_syntax(true);
    for g in crate::engine::GLOBALS {
        c.define_global(g, "").map_err(|e| e.to_string())?;
    }
    c.add_source(text).map_err(|e| e.to_string())?;
    Ok(c.build().iter().count())
}

/// Writes the pinned Forge pack, its manifest and attribution index into
/// `dir`, replacing any previous pack only after every file is written.
pub fn install(dir: &Path, tag: &str, sha256: &str, text: &str) -> std::io::Result<PackManifest> {
    install_pack(dir, "YARA Forge core", tag, &download_url(tag), sha256, text, None)
}

/// [`install`] for any Forge-format rules text (content bundles too).
pub fn install_pack(
    dir: &Path,
    name: &str,
    tag: &str,
    url: &str,
    sha256: &str,
    text: &str,
    released_at: Option<UtcTimestamp>,
) -> std::io::Result<PackManifest> {
    let (_, blocks) = rules::split_forge(text);
    let authors: BTreeMap<String, String> = rules::rule_authors(text).into_iter().collect();
    let mut attribution = Vec::new();
    let mut sources = Vec::new();
    for b in &blocks {
        for r in &b.rules {
            attribution.push(Attribution {
                rule: r.clone(),
                author: authors.get(r).cloned().unwrap_or_else(|| "unknown".into()),
                source: b.source.name.clone(),
                source_url: b.source.url.clone(),
                license: b.source.license.clone(),
            });
        }
        sources.push(SourceSummary {
            name: b.source.name.clone(),
            url: b.source.url.clone(),
            license: b.source.license.clone(),
            rules: b.rules.len(),
        });
    }
    let manifest = PackManifest {
        name: name.into(),
        tag: tag.into(),
        url: url.into(),
        sha256: sha256.into(),
        installed_at: UtcTimestamp::now(),
        rule_count: attribution.len(),
        sources,
        released_at,
    };
    fs::create_dir_all(dir)?;
    let files: [(&str, Vec<u8>); 3] = [
        (RULES_FILE_ENCODED, encode_rules(text)),
        (ATTRIBUTION_FILE, serde_json::to_vec_pretty(&attribution).map_err(std::io::Error::other)?),
        (MANIFEST_FILE, serde_json::to_vec_pretty(&manifest).map_err(std::io::Error::other)?),
    ];
    for (name, bytes) in &files {
        fs::write(dir.join(format!("{name}.new")), bytes)?;
    }
    // Manifest last: `installed` needs it, so a half-done swap reads as the old pack or none.
    for (name, _) in &files {
        fs::rename(dir.join(format!("{name}.new")), dir.join(name))?;
    }
    // A plain copy from an older version: `installed` prefers the encoded
    // file, and an antivirus may have quarantined this one already.
    if let Err(e) = fs::remove_file(dir.join(RULES_FILE))
        && e.kind() != std::io::ErrorKind::NotFound
    {
        tracing::warn!(dir = %dir.display(), "could not remove the old plain rules file: {e}");
    }
    Ok(manifest)
}

/// Downloads the pinned pack, verifies it twice, test-compiles the part this
/// machine may load and installs it. Returns a line for the audit trail.
fn fetch_and_install(dir: &Path, step: &dyn Fn(&str, usize), cancelled: &dyn Fn() -> bool) -> Result<String, String> {
    let agent = agent(Duration::from_secs(120));
    step("Downloading rule pack", 0);
    let release = fetch_release(&agent, PINNED_TAG)?;
    let zip = download(&agent, &download_url(PINNED_TAG))?;
    if cancelled() {
        return Err("cancelled".into());
    }
    step("Verifying SHA-256", 1);
    let sha = crate::engine::sha256_hex(&zip);
    verify_digest(&sha, release.digest.as_deref(), PINNED_TAG)?;
    step("Compiling rules", 2);
    let text = extract_rules(&zip)?;
    let cfg = AvConfig::load();
    let filtered = rules::filter_forge(&text, cfg.allow_copyleft_rules, cfg.allow_noncommercial_rules, cfg.allow_unspecified_rules);
    let loaded = validate(&filtered.text)?;
    step("Installing", 3);
    let manifest = install(dir, PINNED_TAG, &sha, &text).map_err(|e| format!("{}: {e}", dir.display()))?;
    crate::engine::reload();
    step("Installed", 4);
    let dropped: Vec<String> = filtered.dropped.iter().map(|(s, n)| format!("{} ({}, {n} rules)", s.name, s.license)).collect();
    Ok(format!(
        "release {} · sha256 {sha} verified · {} rules in pack, {loaded} loaded{}",
        manifest.tag,
        manifest.rule_count,
        if dropped.is_empty() { String::new() } else { format!(" · not loaded for licence reasons: {}", dropped.join(", ")) }
    ))
}

/// Whether a machine should fetch the pack on its own: nothing else supplies
/// rules and the setting allows it.
pub fn needs_auto_install(enabled: bool, bundle_active: bool, pack_installed: bool) -> bool {
    enabled && !bundle_active && !pack_installed
}

/// First-run install of the pinned pack, so a fresh computer is not left on
/// the built-in rules until someone runs "Update antivirus rules". Fetches a
/// public file and sends nothing about the machine. `Ok(None)`: nothing to do.
/// Listed as [`khandaq_core::privacy::connections::YARA_FORGE`].
pub fn auto_install_if_missing() -> Result<Option<String>, String> {
    let dir = config::rules_dir();
    let cfg = AvConfig::load();
    let allowed = cfg.auto_install_rules && khandaq_core::privacy::allowed(&khandaq_core::privacy::connections::YARA_FORGE);
    if !needs_auto_install(allowed, crate::content::active().is_some(), dir.join(MANIFEST_FILE).is_file()) {
        return Ok(None);
    }
    fetch_and_install(&dir, &|_, _| {}, &|| false).map(Some)
}

pub struct UpdateRules {
    meta: ActionMeta,
    dir: PathBuf,
}

impl UpdateRules {
    pub fn new() -> Self {
        Self {
            meta: ActionMeta {
                id: "av.rules.update",
                title: "Update antivirus rules",
                domain: Domain::Software,
                targets: Targets::EVERYWHERE,
                description: "Fallback when no signed content bundle is installed: downloads the pinned YARA Forge core rule pack, verifies its SHA-256, and installs it.",
                requires_admin: true,
                reversible: false,
            },
            dir: config::rules_dir(),
        }
    }
}

impl Default for UpdateRules {
    fn default() -> Self {
        Self::new()
    }
}

impl Action for UpdateRules {
    fn meta(&self) -> &ActionMeta {
        &self.meta
    }

    fn plan(&self, _ctx: &CheckContext, args: &BTreeMap<String, String>) -> Result<ActionPlan, CheckError> {
        if let Some(c) = crate::content::active() {
            return Ok(ActionPlan {
                action_id: self.meta.id.into(),
                args: args.clone(),
                summary: format!("Rules come from the signed content bundle {} (the pinned download is only a fallback)", c.version),
                items: Vec::new(),
                reboot_may_be_required: false,
                warnings: Vec::new(),
                planned_at: UtcTimestamp::now(),
            });
        }
        let current = installed(&self.dir).map(|(m, _)| m);
        let up_to_date = is_current(current.as_ref());
        // Already current: nothing to download, so no need to ask GitHub (which
        // may be blocked or rate-limited) about the release.
        let release_size =
            if up_to_date { 0 } else { fetch_release(&agent(Duration::from_secs(30)), PINNED_TAG).map_err(CheckError::Other)?.size };
        let cfg = AvConfig::load();
        let mut warnings = Vec::new();
        if !cfg.allow_copyleft_rules || !cfg.allow_noncommercial_rules || !cfg.allow_unspecified_rules {
            warnings.push(
                "Rule sets licensed GPL, for non-commercial use only, or with no clear licence are installed but not loaded (see allow_copyleft_rules, allow_noncommercial_rules and allow_unspecified_rules in av.json)."
                    .into(),
            );
        }
        let items = if up_to_date {
            Vec::new()
        } else {
            vec![PlanItem {
                name: format!("YARA Forge core rules ({} KB)", release_size / 1024),
                from: Some(current.as_ref().map_or_else(|| "starter rules only".into(), |m| format!("release {}", m.tag))),
                to: Some(format!("release {PINNED_TAG}")),
            }]
        };
        Ok(ActionPlan {
            action_id: self.meta.id.into(),
            args: args.clone(),
            summary: if up_to_date {
                "Malware scanning rules are up to date".into()
            } else {
                format!("Install YARA Forge core rules, release {PINNED_TAG}")
            },
            items,
            reboot_may_be_required: false,
            warnings,
            planned_at: UtcTimestamp::now(),
        })
    }

    fn apply(
        &self,
        _ctx: &CheckContext,
        plan: &ActionPlan,
        approved_by: &str,
        progress: &dyn Fn(Progress),
        cancelled: &dyn Fn() -> bool,
    ) -> Result<ActionOutcome, CheckError> {
        let started_at = UtcTimestamp::now();
        let name = plan.items.first().map_or_else(|| "YARA Forge core rules".into(), |i| i.name.clone());
        let step = |current: &str, done: usize| progress(Progress { current: current.into(), done, total: 4 });
        let result = fetch_and_install(&self.dir, &step, cancelled);
        let item = match result {
            Ok(detail) => ItemOutcome { name, succeeded: true, detail: Some(detail) },
            Err(e) => ItemOutcome { name, succeeded: false, detail: Some(e) },
        };
        let items = vec![item];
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

/// `av.rules.status`: which rules are loaded and how old they are.
pub struct RulesStatus {
    meta: CheckMeta,
}

impl RulesStatus {
    pub fn new() -> Self {
        Self {
            meta: CheckMeta {
                id: "av.rules.status",
                title: "Malware scanning rules",
                domain: Domain::Software,
                targets: Targets::EVERYWHERE,
                severity: Severity::Medium,
                description: "Whether the full YARA rule pack is installed and how many rules are active.",
                requires_admin: false,
                interval: Duration::from_secs(6 * 3600),
            },
        }
    }
}

impl Default for RulesStatus {
    fn default() -> Self {
        Self::new()
    }
}

/// Pack older than this is flagged.
pub const STALE_DAYS: i64 = 45;
/// Content bundles are published daily; one older than this is flagged.
pub const CONTENT_STALE_DAYS: i64 = 7;

/// When a pack was published: a content bundle's issue time, else the Forge
/// tag (`YYYYMMDD`), else when it was installed.
pub fn released(m: &PackManifest) -> UtcTimestamp {
    m.released_at.or_else(|| khandaq_time::Date::strptime("%Y%m%d", &m.tag).ok().and_then(UtcTimestamp::midnight)).unwrap_or(m.installed_at)
}

pub fn evaluate_rules(meta: &CheckMeta, active: usize, pack: Option<&PackManifest>, clamd: bool, now: UtcTimestamp) -> Finding {
    let extra = if clamd { " · clamd also scanning" } else { "" };
    match pack {
        None => meta
            .warn(format!("Only the {active} built-in starter rules are active"))
            .key("sum.av.rules.status.starter", &[("n", &active.to_string())])
            .evidence("active_rules", active)
            .remediation("Run \"Update antivirus rules\" to install the YARA Forge core pack.")
            .fix(khandaq_core::FixRef::new("av.rules.update")),
        Some(m) if m.from_content() => {
            let released = m.released_at.unwrap_or(m.installed_at);
            let age = (now - released).num_days();
            let f = if age > CONTENT_STALE_DAYS {
                meta.warn(format!("Antivirus content {} is {age} days old", m.tag))
                    .key("sum.av.rules.status.content_stale", &[("tag", &m.tag), ("days", &age.to_string())])
                    .remediation(
                        "Content updates daily. Check that this computer can reach the update server (or its mirror), or import a bundle with \"khandaq feeds import\".",
                    )
            } else {
                let key = if clamd { "sum.av.rules.status.content_ok_clamd" } else { "sum.av.rules.status.content_ok" };
                meta.pass(format!("{active} rules active, content {} ({age} days old){extra}", m.tag))
                    .key(key, &[("n", &active.to_string()), ("tag", &m.tag), ("days", &age.to_string())])
            };
            f.evidence("active_rules", active)
                .evidence("pack", &m.name)
                .evidence("release", &m.tag)
                .evidence("sha256", &m.sha256)
                .evidence("released_at", released.to_rfc3339())
                .evidence("age_days", age)
                .evidence("installed_at", m.installed_at.to_rfc3339())
        }
        Some(m) => {
            // The tag is the pack's release date; installing an old pack
            // today does not make it new.
            let released = khandaq_time::Date::strptime("%Y%m%d", &m.tag)
                .ok()
                .and_then(UtcTimestamp::midnight)
                .unwrap_or(m.installed_at);
            let age = (now - released).num_days();
            let f = if m.tag.as_str() < PINNED_TAG {
                // Older than this version's pack (launch audit S10: "is not the one this
                // version installs" did not tell the user what to do).
                meta.warn(format!("Malware rules are out of date (pack {}, this version installs {PINNED_TAG}). Update them.", m.tag))
                    .key("sum.av.rules.status.outdated", &[("tag", &m.tag), ("pinned", PINNED_TAG)])
                    .fix(khandaq_core::FixRef::new("av.rules.update"))
            } else if m.tag != PINNED_TAG {
                meta.warn(format!("Rule pack {} is not the one this version installs ({PINNED_TAG})", m.tag))
                    .key("sum.av.rules.status.unpinned", &[("tag", &m.tag), ("pinned", PINNED_TAG)])
                    .fix(khandaq_core::FixRef::new("av.rules.update"))
            } else if age > STALE_DAYS {
                // "Update antivirus rules" has nothing newer to install, so
                // offering it would be a button that changes nothing.
                meta.warn(format!("Rule pack {} was released {age} days ago", m.tag))
                    .key("sum.av.rules.status.pack_stale", &[("tag", &m.tag), ("days", &age.to_string())])
                    .remediation(
                        "No signed content bundle is installed, and this is the newest fallback pack this version installs. Check for updates or import a content bundle.",
                    )
            } else {
                let key = if clamd { "sum.av.rules.status.forge_ok_clamd" } else { "sum.av.rules.status.forge_ok" };
                meta.pass(format!("{active} rules active, YARA Forge {}{extra}", m.tag)).key(key, &[("n", &active.to_string()), ("tag", &m.tag)])
            };
            f.evidence("active_rules", active).evidence("pack", &m.name).evidence("release", &m.tag).evidence("sha256", &m.sha256).evidence("installed_at", m.installed_at.to_rfc3339())
        }
    }
    .evidence("clamd", clamd)
}

impl Check for RulesStatus {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    fn run(&self, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let engine = crate::engine::shared()?;
        Ok(vec![evaluate_rules(&self.meta, engine.rule_count(), engine.pack(), engine.has_clamd(), UtcTimestamp::now())])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_must_match_release_and_pin() {
        let good = PINNED_SHA256;
        assert!(verify_digest(good, Some(&format!("sha256:{good}")), PINNED_TAG).is_ok());
        assert!(verify_digest(good, None, PINNED_TAG).is_err(), "no published digest");
        assert!(verify_digest(good, Some("sha256:00"), PINNED_TAG).is_err());
        let other = "ab".repeat(32);
        assert!(verify_digest(&other, Some(&format!("sha256:{other}")), PINNED_TAG).is_err(), "pinned tag, wrong bytes");
        assert!(verify_digest(&other, Some(&format!("sha256:{other}")), "20990101").is_ok());
    }

    #[test]
    fn every_github_address_is_listed() {
        let listed = khandaq_core::privacy::connections::YARA_FORGE.hosts;
        for url in [download_url(PINNED_TAG), format!("https://api.github.com/repos/{REPO}/releases/tags/{PINNED_TAG}")] {
            let host = url.trim_start_matches("https://").split('/').next().unwrap();
            assert!(listed.contains(&host), "{host} is not in the privacy registry");
        }
    }

    #[test]
    fn auto_install_only_when_nothing_supplies_rules() {
        assert!(needs_auto_install(true, false, false));
        assert!(!needs_auto_install(false, false, false), "the setting turns it off");
        assert!(!needs_auto_install(true, true, false), "a content bundle supplies rules");
        assert!(!needs_auto_install(true, false, true), "already installed");
    }

    #[test]
    fn release_metadata() {
        let json = r#"{"tag_name":"20261026","assets":[
            {"name":"yara-forge-log.txt","size":1,"digest":"sha256:aa"},
            {"name":"yara-forge-rules-core.zip","size":1744047,"digest":"sha256:95ff"}]}"#;
        assert_eq!(parse_release(json, ASSET).unwrap(), ReleaseAsset { digest: Some("sha256:95ff".into()), size: 1744047 });
        assert!(parse_release(r#"{"assets":[]}"#, ASSET).is_err());
    }

    #[test]
    fn install_writes_pack_manifest_and_attribution() {
        let dir = tempfile::tempdir().unwrap();
        let text = "import \"pe\"\n/*\n * YARA Rule Set\n * Repository Name: Elceef\n * Repository: https://github.com/elceef/yara-rulz\n *\n * LICENSE\n *\n * MIT License\n */\n\
rule ELCEEF_A\n{\n\tmeta:\n\t\tauthor = \"marcin@ulikowski.pl\"\n\t\tscore = 75\n\tstrings:\n\t\t$a = \"kq-unit-test-marker\"\n\tcondition:\n\t\t$a\n}\n";
        assert_eq!(validate(text).unwrap(), 1);
        let m = install(dir.path(), "20990101", "abc", text).unwrap();
        assert_eq!(m.rule_count, 1);
        assert_eq!(m.sources[0].license, "MIT");
        let (back, body) = installed(dir.path()).unwrap();
        assert_eq!(back, m);
        assert_eq!(body, text);
        let attr: Vec<Attribution> = serde_json::from_slice(&fs::read(dir.path().join(ATTRIBUTION_FILE)).unwrap()).unwrap();
        assert_eq!(attr[0].author, "marcin@ulikowski.pl");
        assert_eq!(attr[0].source, "Elceef");

        // The installed pack compiles next to the starter pack and attributes matches.
        let f = rules::filter_forge(&body, false, false, false);
        let engine = crate::engine::Engine::compile(Some((&f.text, f.index))).unwrap();
        assert_eq!(engine.rule_count(), crate::engine::Engine::compile(None).unwrap().rule_count() + 1);
        let r = engine.scanner(Default::default()).scan_bytes(Path::new("x.bin"), b"... kq-unit-test-marker ...");
        assert_eq!(r.detections[0].info.rule, "ELCEEF_A");
        assert_eq!(r.detections[0].info.license, "MIT");
        assert_eq!(r.detections[0].info.source, "Elceef (https://github.com/elceef/yara-rulz)");
        assert_eq!(r.detections[0].info.author, "marcin@ulikowski.pl");
    }

    #[test]
    fn rules_status() {
        let meta = RulesStatus::new().meta;
        let now = UtcTimestamp::now();
        assert_eq!(evaluate_rules(&meta, 4, None, false, now).status, khandaq_core::Status::Warn);
        let m = PackManifest {
            name: "YARA Forge core".into(),
            tag: PINNED_TAG.into(),
            url: String::new(),
            sha256: PINNED_SHA256.into(),
            installed_at: now,
            rule_count: 5128,
            sources: Vec::new(),
            released_at: None,
        };
        let released = UtcTimestamp::from_civil(khandaq_time::Date::strptime("%Y%m%d", PINNED_TAG).unwrap().at(12, 0, 0, 0)).unwrap();
        assert_eq!(evaluate_rules(&meta, 3400, Some(&m), false, released).status, khandaq_core::Status::Pass);
        let stale = evaluate_rules(&meta, 3400, Some(&m), false, released + khandaq_time::Duration::days(60));
        assert_eq!(stale.status, khandaq_core::Status::Warn);
        assert!(stale.fix.is_none(), "the update action has nothing newer to install");
        let other = PackManifest { tag: "20250101".into(), ..m };
        let f = evaluate_rules(&meta, 3400, Some(&other), false, released);
        assert_eq!(f.status, khandaq_core::Status::Warn);
        assert!(f.fix.is_some());
        // Launch audit S10: an older pack says plainly that the rules are out of date.
        assert!(f.summary.starts_with("Malware rules are out of date"), "{}", f.summary);
        assert_eq!(f.summary_key.as_ref().unwrap().key, "sum.av.rules.status.outdated");
        let newer = PackManifest { tag: "20991231".into(), ..other.clone() };
        assert_eq!(evaluate_rules(&meta, 3400, Some(&newer), false, released).summary_key.unwrap().key, "sum.av.rules.status.unpinned");

        // Content bundles are judged by their publish time, not a tag.
        let content = PackManifest {
            name: CONTENT_PACK.into(),
            tag: "2026.11.04.1".into(),
            released_at: Some(now - khandaq_time::Duration::days(2)),
            ..other
        };
        let f = evaluate_rules(&meta, 3400, Some(&content), false, now);
        assert_eq!(f.status, khandaq_core::Status::Pass, "{}", f.summary);
        let f = evaluate_rules(&meta, 3400, Some(&content), false, now + khandaq_time::Duration::days(6));
        assert_eq!(f.status, khandaq_core::Status::Warn);
        assert!(f.summary.contains("8 days"));
    }

    const SAMPLE_RULES: &str = "rule sample { strings: $a = \"kq-marker-0042x\" condition: $a }\n";

    #[test]
    fn rules_round_trip_and_never_hit_the_disk_as_text() {
        let bytes = encode_rules(SAMPLE_RULES);
        assert!(bytes.starts_with(RULES_MAGIC));
        assert!(!bytes.windows(15).any(|w| w == b"kq-marker-0042x"), "the quoted string must not appear on disk");
        assert!(!bytes.windows(4).any(|w| w == b"rule"));
        assert_eq!(decode_rules(&bytes).unwrap(), SAMPLE_RULES);
        assert_eq!(decode_rules(&encode_rules("")).unwrap(), "");
    }

    /// The publishing scripts encode with `crates/khandaq-publish/scripts/kqrules.py`;
    /// `test_kqrules.py` checks the same vector, and the format is the
    /// `kqrules1` encoding of the content manifest (packaging/UPDATES.md).
    #[test]
    fn encoding_matches_the_python_tooling() {
        let hex: String = encode_rules("kq-marker-0042x\n").iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "4b5152554c4553314f587fe121f30a03135500f2a5a31b5e276a0295cd83b04bfffff1f10ceb183a11390cf783c1e86815b0cec14d7ebc5e");
    }

    #[test]
    fn damaged_or_foreign_rules_files_are_refused() {
        let mut bytes = encode_rules(SAMPLE_RULES);
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        assert!(decode_rules(&bytes).unwrap_err().contains("damaged"));
        assert!(decode_rules(&encode_rules(SAMPLE_RULES)[..20]).is_err());
        assert!(decode_rules(SAMPLE_RULES.as_bytes()).is_err());
    }

    #[test]
    fn install_writes_only_the_encoded_file_and_replaces_an_old_plain_one() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(RULES_FILE), "rule old { condition: false }").unwrap();
        // An older version's pack still loads.
        fs::write(dir.path().join(MANIFEST_FILE), b"{\"name\":\"x\",\"tag\":\"t\",\"url\":\"\",\"sha256\":\"\",\"installed_at\":\"2026-11-01T00:00:00Z\",\"rule_count\":1,\"sources\":[]}").unwrap();
        assert_eq!(installed(dir.path()).unwrap().1, "rule old { condition: false }");

        install_pack(dir.path(), CONTENT_PACK, "v", "u", "s", SAMPLE_RULES, None).unwrap();
        assert!(!dir.path().join(RULES_FILE).exists(), "the plain copy is removed");
        let on_disk = fs::read(dir.path().join(RULES_FILE_ENCODED)).unwrap();
        assert!(!on_disk.windows(15).any(|w| w == b"kq-marker-0042x"));
        for e in fs::read_dir(dir.path()).unwrap() {
            let name = e.unwrap().file_name();
            assert!(!name.to_string_lossy().ends_with(".new"), "no staging files left: {name:?}");
        }
        assert_eq!(installed(dir.path()).unwrap().1, SAMPLE_RULES);

        // A damaged file is not loaded, and the plain name is no fallback for it.
        fs::write(dir.path().join(RULES_FILE_ENCODED), b"KQRULES1short").unwrap();
        fs::write(dir.path().join(RULES_FILE), "rule planted { condition: true }").unwrap();
        assert!(installed(dir.path()).is_none());
    }

    /// Planning with the pinned pack installed needs no network: it used to
    /// ask api.github.com first, and failed where GitHub is blocked.
    #[test]
    fn up_to_date_plan_needs_no_github() {
        let dir = std::env::temp_dir().join(format!("kq-rules-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let m = PackManifest {
            name: "YARA Forge core".into(),
            tag: PINNED_TAG.into(),
            url: String::new(),
            sha256: PINNED_SHA256.into(),
            installed_at: UtcTimestamp::now(),
            rule_count: 1,
            sources: Vec::new(),
            released_at: None,
        };
        fs::write(dir.join(MANIFEST_FILE), serde_json::to_vec(&m).unwrap()).unwrap();
        fs::write(dir.join(RULES_FILE), "rule x { condition: false }").unwrap();
        assert!(is_current(Some(&m)));
        let action = UpdateRules { meta: UpdateRules::new().meta, dir: dir.clone() };
        let ctx = CheckContext { is_elevated: false, platform: khandaq_core::PlatformInfo::detect() };
        let plan = action.plan(&ctx, &BTreeMap::new()).unwrap();
        assert!(plan.items.is_empty());
        assert_eq!(plan.summary, "Malware scanning rules are up to date");
        let _ = fs::remove_dir_all(dir);
    }
}
