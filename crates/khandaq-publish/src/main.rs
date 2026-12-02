//! `khandaq-publish`: builds and signs what the update channels serve.
//! Run it on the offline signing machine (see `docs/admin-guide.md`,
//! "Publishing updates"). Output is a folder in the channel layout, ready to
//! copy to the update server or a mirror:
//!
//! ```text
//! <out>/<channel>/manifest.json(.sig)            release manifest
//! <out>/<channel>/timestamp.json(.sig)           its timestamp (`timestamp`, CI)
//! <out>/<channel>/<version>/<package>            packages
//! <out>/content/<channel>/manifest.json(.sig)    content manifest
//! <out>/content/<channel>/timestamp.json(.sig)   its timestamp
//! <out>/content/<channel>/rules/forge.kqr …      content files
//! ```
//!
//! Rule text is only ever written encoded (`rules/forge.kqr`, format
//! `kqrules1`, `packaging/UPDATES.md` "Encoded rules on disk"): antivirus
//! products quarantine plain YARA text, also on a signing machine. The
//! manifest names the plain `rules/forge.yar` (what agents up to 1.0.2 read
//! from the server) with an `encoded` entry for the `.kqr` copy;
//! `publish_content.py` uploads the plain file decoded in memory.
//!
//! Roles (`packaging/UPDATES.md`): `release` and `content` keys sign
//! manifests, the online `timestamp` key signs `timestamp.json` daily, the
//! offline `recovery` key signs key-rotation statements only.
//!
//! Release files (`SHA256SUMS-*.txt`, `khandaq-binaries.sha256`) get a
//! detached `KQF1` signature with the release-file key (`sign-files`), and
//! `osv-subset` turns NVD pages into the bundle's OSV subset (daily content
//! workflow). The release pipeline around this tool is in
//! `docs/release-runbook.md`.
//!
//! Content is test-compiled with the built-in rules and scanned against a
//! clean false-positive corpus before anything is signed: a single hit by a
//! bundle rule or hash list stops the build.

mod osv_subset;

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use khandaq_time::{TimeDelta, UtcTimestamp};
use khandaq_update::{
    Artifact, ENCODING_KQRULES1, Encoded, Keys, Kind, Manifest, Role, Rollout, SCHEMA, Signed, SigningKey, Timestamp, sha256_hex, sig,
};

#[derive(Parser)]
#[command(name = "khandaq-publish", about = "Build and sign Al-Khandaq update manifests and content bundles")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// A new signing key (release, content, timestamp or recovery). Refuses to overwrite a file.
    Keygen {
        #[arg(long, value_enum)]
        kind: KeyArg,
        #[arg(long)]
        out: PathBuf,
    },
    /// Sign a release: copies the packages and writes <out>/<channel>/manifest.json(.sig).
    Release {
        #[command(flatten)]
        common: Common,
        /// The new version (semver).
        #[arg(long)]
        version: String,
        /// Oldest running version that may update straight to this one.
        #[arg(long)]
        min_version: Option<String>,
        #[arg(long)]
        notes: Option<String>,
        #[arg(long)]
        notes_url: Option<String>,
        /// The release fixes a security problem: home installations install it
        /// automatically in the maintenance window.
        #[arg(long)]
        security: bool,
        /// PLATFORM:PACKAGE:FILE[:AUTHENTICODE_SUBJECT], e.g. windows-x86_64:msi:AlKhandaq-1.1.0-x64.msi:Akhund Baba
        #[arg(long = "package", required = true)]
        packages: Vec<String>,
        /// The previous release's packages, for rollback: PLATFORM:PACKAGE:VERSION:FILE
        #[arg(long = "previous")]
        previous: Vec<String>,
    },
    /// Build, test and sign the content bundle.
    Content {
        #[command(flatten)]
        common: Common,
        /// Bundle version label, e.g. 2026.11.04.1 (default: today's date + .1).
        #[arg(long)]
        version: Option<String>,
        /// The YARA Forge rules file (Forge format). Copyleft and non-commercial
        /// rule sets are dropped here, so the bundle only carries permissive rules.
        #[arg(long)]
        forge: Option<PathBuf>,
        /// Extra own rules (Forge format, one block per file with its licence).
        #[arg(long = "own-rules")]
        own_rules: Vec<PathBuf>,
        /// IOC lists: sslbl.csv, feodo.csv, *.sha256 (CC0 only).
        #[arg(long = "ioc")]
        iocs: Vec<PathBuf>,
        /// Behaviour rules (Sigma YAML files). Each rule needs `author` and
        /// `license` (DRL 1.1 for SigmaHQ rules); copyleft and non-commercial ones are refused.
        #[arg(long = "sigma")]
        sigma: Vec<PathBuf>,
        #[arg(long)]
        kev: Option<PathBuf>,
        #[arg(long)]
        epss: Option<PathBuf>,
        /// OSV-schema records for the Windows app table (`sw.vuln.apps`).
        #[arg(long)]
        osv: Option<PathBuf>,
        /// LOLDrivers `drivers.json` (Apache-2.0) for `sw.drivers.vulnerable`.
        #[arg(long)]
        loldrivers: Option<PathBuf>,
        /// Clean files no rule or hash may match (scanned recursively).
        #[arg(long = "corpus", required = true)]
        corpus: Vec<PathBuf>,
        /// Also sign timestamp.json with this (online) timestamp key.
        #[arg(long)]
        timestamp_key: Option<PathBuf>,
        /// Also write an offline bundle for `khandaq feeds import` (needs --timestamp-key).
        #[arg(long)]
        bundle: Option<PathBuf>,
    },
    /// Re-sign a published manifest with a new sequence and expiry (weekly,
    /// so agents never see it expire), or change its rollout or halt it.
    Resign {
        #[arg(long, value_enum)]
        kind: KindArg,
        /// The folder holding manifest.json and manifest.json.sig.
        #[arg(long)]
        dir: PathBuf,
        #[arg(long = "key", required = true)]
        keys: Vec<PathBuf>,
        #[arg(long)]
        sequence: u64,
        /// Days until the manifest expires (at most 365; the daily timestamp keeps it fresh).
        #[arg(long, default_value_t = 180)]
        valid_days: i64,
        #[arg(long)]
        rollout: Option<u8>,
        /// Stop the rollout everywhere (the kill switch).
        #[arg(long)]
        halt: bool,
        /// Resume a halted rollout.
        #[arg(long, conflicts_with = "halt")]
        resume: bool,
        #[arg(long = "rotation")]
        rotations: Vec<PathBuf>,
    },
    /// A key-rotation statement (KQK2). Put the printed line in a file and
    /// pass it with --rotation when signing (manifests for release/content
    /// keys, `timestamp` for timestamp keys). Retiring or --reset needs the
    /// recovery key (or two pinned keys of the role) among --key.
    Rotate {
        #[arg(long, value_enum)]
        role: RoleArg,
        /// Strictly above the last statement for this role.
        #[arg(long)]
        sequence: u64,
        /// Days agents still apply the statement (at most 400).
        #[arg(long, default_value_t = 180)]
        valid_days: i64,
        /// Public key (base64) to trust for the role.
        #[arg(long = "add")]
        add: Vec<String>,
        /// Key id to stop trusting.
        #[arg(long = "retire")]
        retire: Vec<String>,
        /// Forget every learned key of the role except those added here (recovery key).
        #[arg(long)]
        reset: bool,
        /// Signing key files: a trusted key of the role and/or the recovery key.
        #[arg(long = "key", required = true)]
        keys: Vec<PathBuf>,
    },
    /// Sign timestamp.json for a published channel folder (the online key,
    /// daily). Upload it after the manifest.
    Timestamp {
        #[arg(long, value_enum)]
        kind: KindArg,
        /// The folder holding manifest.json (`<out>/<channel>` or `<out>/content/<channel>`).
        #[arg(long)]
        dir: PathBuf,
        #[arg(long = "key", required = true)]
        keys: Vec<PathBuf>,
        /// Strictly increasing per channel (default: the Unix time now).
        #[arg(long)]
        sequence: Option<u64>,
        /// Days until it expires (at most 8).
        #[arg(long, default_value_t = 7)]
        valid_days: i64,
        /// KQK2 statements for timestamp keys.
        #[arg(long = "rotation")]
        rotations: Vec<PathBuf>,
    },
    /// Pack a published, timestamped channel folder into an offline bundle:
    /// .kqrelease (khandaq self-update import) or .kqbundle (khandaq feeds import).
    Bundle {
        #[arg(long, value_enum)]
        kind: KindArg,
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        out: PathBuf,
        /// Release bundles: only the packages for these platforms (default: all).
        #[arg(long = "platform")]
        platforms: Vec<String>,
        /// Content bundles: also carry the plain rules text, for agents up to
        /// 1.0.2. Antivirus products quarantine it: build these off Windows.
        #[arg(long)]
        legacy_plain: bool,
    },
    /// Detached release-file signatures (`<file>.sig`, KQF1) with the
    /// release-file key: SHA256SUMS-*.txt and khandaq-binaries.sha256.
    SignFiles {
        /// The release-file key (never a licence or update key).
        #[arg(long)]
        key: PathBuf,
        #[arg(required = true)]
        files: Vec<PathBuf>,
    },
    /// Check `<file>.sig` of each file against a .pub file (packaging/keys/release-files.pub).
    VerifyFiles {
        #[arg(long)]
        keys: PathBuf,
        #[arg(required = true)]
        files: Vec<PathBuf>,
    },
    /// The catalog's NVD products, one `vendor:product` per line (CPE-escaped),
    /// for the content workflow's NVD download.
    CatalogCpes,
    /// The OSV subset (`--osv` of `content`) from a folder of NVD CVE API 2.0 pages.
    OsvSubset {
        /// Folder of NVD pages (*.json), e.g. from `virtualMatchString=cpe:2.3:a:<vendor>:<product>`.
        #[arg(long)]
        nvd: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Verify a published folder as an agent would (keys: .pub files).
    Verify {
        #[arg(long, value_enum)]
        kind: KindArg,
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        channel: String,
        /// The .pub file of the manifest signers (release.pub or content.pub).
        #[arg(long)]
        keys: PathBuf,
        /// timestamp.pub.
        #[arg(long)]
        timestamp_keys: PathBuf,
        /// recovery.pub (when the signature files carry rotation statements).
        #[arg(long)]
        recovery_keys: Option<PathBuf>,
        /// Skip artifacts that are not in the folder (a mirror of some platforms
        /// only); the signatures and every artifact present are still checked.
        #[arg(long)]
        present_only: bool,
    },
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum KindArg {
    Release,
    Content,
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum RoleArg {
    Release,
    Content,
    Timestamp,
}

impl From<RoleArg> for Role {
    fn from(r: RoleArg) -> Self {
        match r {
            RoleArg::Release => Role::Release,
            RoleArg::Content => Role::Content,
            RoleArg::Timestamp => Role::Timestamp,
        }
    }
}

/// Every key `keygen` makes.
#[derive(Clone, Copy, PartialEq, Eq, Debug, clap::ValueEnum)]
enum KeyArg {
    Release,
    Content,
    Timestamp,
    Recovery,
}

impl From<KindArg> for Kind {
    fn from(k: KindArg) -> Self {
        match k {
            KindArg::Release => Kind::Release,
            KindArg::Content => Kind::Content,
        }
    }
}

#[derive(clap::Args)]
struct Common {
    /// Signing key file(s); give the old and the new key while rotating.
    #[arg(long = "key", required = true)]
    keys: Vec<PathBuf>,
    #[arg(long, default_value = "stable")]
    channel: String,
    /// Strictly greater than the last published one for this channel.
    #[arg(long)]
    sequence: u64,
    /// Days until the manifest expires (at most 365; the daily timestamp keeps it fresh).
    #[arg(long, default_value_t = 180)]
    valid_days: i64,
    /// Staged rollout, percent of installations.
    #[arg(long, default_value_t = 100)]
    rollout: u8,
    /// KQK1 rotation statement files to include.
    #[arg(long = "rotation")]
    rotations: Vec<PathBuf>,
    /// Output folder (the channel root).
    #[arg(long)]
    out: PathBuf,
}

fn main() -> ExitCode {
    let result = match Cli::parse().command {
        Command::Keygen { kind, out } => keygen(kind, &out),
        Command::Release { common, version, min_version, notes, notes_url, security, packages, previous } => {
            release(&common, &version, (min_version, notes, notes_url, security), &packages, &previous)
        }
        Command::Content { common, version, forge, own_rules, iocs, sigma, kev, epss, osv, loldrivers, corpus, timestamp_key, bundle } => {
            let inputs = ContentInputs { forge, own_rules, iocs, sigma, kev, epss, osv, loldrivers };
            content(&common, version, &inputs, &corpus, timestamp_key.as_deref(), bundle.as_deref())
        }
        Command::Resign { kind, dir, keys, sequence, valid_days, rollout, halt, resume, rotations } => {
            resign(kind.into(), &dir, &keys, sequence, valid_days, rollout, halt.then_some(true).or(resume.then_some(false)), &rotations)
        }
        Command::Rotate { role, sequence, valid_days, add, retire, reset, keys } => {
            rotate(role.into(), sequence, valid_days, &add, &retire, reset, &keys, UtcTimestamp::now()).map(|line| println!("{line}"))
        }
        Command::Timestamp { kind, dir, keys, sequence, valid_days, rotations } => {
            timestamp(kind.into(), &dir, &keys, sequence, valid_days, &rotations, UtcTimestamp::now())
        }
        Command::Bundle { kind, dir, out, platforms, legacy_plain } => bundle(kind.into(), &dir, &out, &platforms, legacy_plain),
        Command::SignFiles { key, files } => sign_files(&key, &files),
        Command::VerifyFiles { keys, files } => verify_files(&keys, &files),
        Command::CatalogCpes => {
            for (v, p) in osv_subset::catalog_cpes() {
                println!("{v}:{p}");
            }
            Ok(())
        }
        Command::OsvSubset { nvd, out } => osv_subset::build(&nvd, UtcTimestamp::now()).and_then(|(subset, n)| {
            write(&out, subset.to_string().as_bytes())?;
            println!("OSV subset: {n} CVEs for catalog products -> {}", out.display());
            Ok(())
        }),
        Command::Verify { kind, dir, channel, keys, timestamp_keys, recovery_keys, present_only } => {
            verify(kind.into(), &dir, &channel, &keys, &timestamp_keys, recovery_keys.as_deref(), present_only)
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("khandaq-publish: {e}");
            ExitCode::FAILURE
        }
    }
}

fn read(path: &Path) -> Result<Vec<u8>, String> {
    fs::read(path).map_err(|e| format!("{}: {e}", path.display()))
}

fn write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(p) = path.parent() {
        fs::create_dir_all(p).map_err(|e| format!("{}: {e}", p.display()))?;
    }
    fs::write(path, bytes).map_err(|e| format!("{}: {e}", path.display()))
}

fn load_keys(paths: &[PathBuf]) -> Result<Vec<SigningKey>, String> {
    paths
        .iter()
        .map(|p| {
            let text = String::from_utf8(read(p)?).map_err(|_| format!("{} is not text", p.display()))?;
            SigningKey::from_file_text(&text).map_err(|e| format!("{}: {e}", p.display()))
        })
        .collect()
}

fn load_rotations(paths: &[PathBuf]) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for p in paths {
        let text = String::from_utf8(read(p)?).map_err(|_| format!("{} is not text", p.display()))?;
        out.extend(text.lines().map(str::trim).filter(|l| l.starts_with(sig::ROTATION_PREFIX)).map(String::from));
    }
    Ok(out)
}

fn keygen(kind: KeyArg, out: &Path) -> Result<(), String> {
    let (key, text) = SigningKey::generate().map_err(|e| e.to_string())?;
    let (label, file) = match kind {
        KeyArg::Release => {
            ("RELEASE-UPDATE signing key. SECRET: anyone with this file can ship code to every Al-Khandaq agent.", "release.pub")
        }
        KeyArg::Content => ("CONTENT signing key. SECRET: anyone with this file can change antivirus rules on every agent.", "content.pub"),
        KeyArg::Timestamp => {
            ("TIMESTAMP signing key (online, CI). SECRET: anyone with this file can hold agents on the current manifests.", "timestamp.pub")
        }
        KeyArg::Recovery => {
            ("RECOVERY key. SECRET, OFFLINE, apart from the release key: it can retire any update key on every agent.", "recovery.pub")
        }
    };
    let text = text.replace("licence signing key. SECRET: anyone with this file can issue licences.", label);
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(out)
        .and_then(|mut f| std::io::Write::write_all(&mut f, text.as_bytes()))
        .map_err(|e| format!("cannot write {}: {e}", out.display()))?;
    println!("Private key written to {} (key id {}). Keep it offline, with a backup.", out.display(), key.public().id());
    println!("Public key, for crates/khandaq-update/keys/{file}:\n{}", key.public().to_base64());
    Ok(())
}

fn manifest(common: &Common, kind: Kind, version: &str, now: UtcTimestamp, artifacts: Vec<Artifact>) -> Result<Manifest, String> {
    if !(1..=365).contains(&common.valid_days) {
        return Err("--valid-days must be 1 to 365".into());
    }
    if common.rollout > 100 {
        return Err("--rollout is a percentage".into());
    }
    Ok(Manifest {
        schema: SCHEMA,
        kind,
        channel: common.channel.clone(),
        sequence: common.sequence,
        issued_at: now,
        expires_at: now + TimeDelta::days(common.valid_days),
        version: version.into(),
        min_version: None,
        security: false,
        rollout: Rollout { percent: common.rollout, halt: false },
        notes: None,
        notes_url: None,
        artifacts,
    })
}

/// Writes manifest.json and manifest.json.sig into `dir`, after checking
/// that the result verifies with the signing keys' public halves.
fn sign_into(dir: &Path, m: &Manifest, keys: &[SigningKey], rotations: &[String]) -> Result<(), String> {
    let bytes = m.to_bytes();
    let signers: Vec<&SigningKey> = keys.iter().collect();
    let sig_text = sig::signature_file(&signers, m.kind, &bytes, rotations);
    let pubs = Keys { targets: keys.iter().map(SigningKey::public).collect(), ..Keys::default() };
    let check = khandaq_update::verify_targets(
        &bytes,
        &sig_text,
        &pubs,
        &Default::default(),
        khandaq_update::Expect::online(m.kind, &m.channel, UtcTimestamp::now()),
    )
    .map_err(|e| format!("the signed manifest does not verify: {e}"))?;
    write(&dir.join("manifest.json"), &bytes)?;
    write(&dir.join("manifest.json.sig"), sig_text.as_bytes())?;
    println!("Signed {} manifest {} (sequence {}, key {}) in {}", m.kind, m.version, m.sequence, check.key_id, dir.display());
    Ok(())
}

fn artifact_for(path: &Path, rel: String) -> Result<(Artifact, Vec<u8>), String> {
    let bytes = read(path)?;
    let a = Artifact {
        path: rel,
        size: bytes.len() as u64,
        sha256: sha256_hex(&bytes),
        platform: None,
        package: None,
        version: None,
        authenticode_subject: None,
        role: None,
        license: None,
        source: None,
        encoded: None,
    };
    Ok((a, bytes))
}

fn file_name(p: &Path) -> Result<String, String> {
    p.file_name().and_then(|n| n.to_str()).map(String::from).ok_or_else(|| format!("{} has no file name", p.display()))
}

fn release(
    common: &Common,
    version: &str,
    (min_version, notes, notes_url, security): (Option<String>, Option<String>, Option<String>, bool),
    packages: &[String],
    previous: &[String],
) -> Result<(), String> {
    khandaq_update::parse_version(version).map_err(|e| e.to_string())?;
    let keys = load_keys(&common.keys)?;
    let dir = common.out.join(&common.channel);
    let mut artifacts = Vec::new();
    let mut add = |platform: &str, package: &str, ver: &str, file: &Path, subject: Option<&str>, own: bool| -> Result<(), String> {
        let name = file_name(file)?;
        let (mut a, bytes) = artifact_for(file, format!("{ver}/{name}"))?;
        a.platform = Some(platform.into());
        a.package = Some(package.into());
        a.version = (!own).then(|| ver.to_string());
        a.authenticode_subject = subject.map(String::from);
        if package == "msi" || package == "exe" {
            println!("note: {} must carry an Authenticode signature{}", name, subject.map(|s| format!(" by {s:?}")).unwrap_or_default());
        }
        write(&dir.join(ver).join(&name), &bytes)?;
        artifacts.push(a);
        Ok(())
    };
    for p in packages {
        let parts: Vec<&str> = p.splitn(4, ':').collect();
        let [platform, package, file, rest @ ..] = parts.as_slice() else {
            return Err(format!("--package {p:?}: expected PLATFORM:PACKAGE:FILE"));
        };
        // A Windows path's drive letter: rejoin "C" + ":\…".
        let (file, subject) = rejoin_drive(file, rest);
        add(platform, package, version, Path::new(&file), subject.as_deref(), true)?;
    }
    for p in previous {
        let parts: Vec<&str> = p.splitn(5, ':').collect();
        let [platform, package, ver, file, rest @ ..] = parts.as_slice() else {
            return Err(format!("--previous {p:?}: expected PLATFORM:PACKAGE:VERSION:FILE"));
        };
        khandaq_update::parse_version(ver).map_err(|e| e.to_string())?;
        let (file, subject) = rejoin_drive(file, rest);
        add(platform, package, ver, Path::new(&file), subject.as_deref(), false)?;
    }
    let mut m = manifest(common, Kind::Release, version, UtcTimestamp::now(), artifacts)?;
    m.min_version = min_version;
    m.notes = notes;
    m.notes_url = notes_url;
    m.security = security;
    sign_into(&dir, &m, &keys, &load_rotations(&common.rotations)?)
}

/// `C` + `\x\y.msi[:subject]` -> (`C:\x\y.msi`, subject).
fn rejoin_drive(file: &str, rest: &[&str]) -> (String, Option<String>) {
    let rest = rest.first().copied();
    if file.len() == 1
        && file.chars().all(|c| c.is_ascii_alphabetic())
        && let Some(r) = rest
    {
        let (path, subject) = match r.split_once(':') {
            Some((p, s)) => (p, Some(s.to_string())),
            None => (r, None),
        };
        return (format!("{file}:{path}"), subject);
    }
    (file.to_string(), rest.map(String::from))
}

struct ContentInputs {
    forge: Option<PathBuf>,
    own_rules: Vec<PathBuf>,
    iocs: Vec<PathBuf>,
    sigma: Vec<PathBuf>,
    kev: Option<PathBuf>,
    epss: Option<PathBuf>,
    osv: Option<PathBuf>,
    loldrivers: Option<PathBuf>,
}

/// A rules file, plain or encoded (`fetch_feeds.py` keeps the Forge set as
/// `yara-rules-core.kqr`, so no plain rule text lands on the signing machine).
fn read_rules(path: &Path) -> Result<String, String> {
    let bytes = read(path)?;
    if bytes.starts_with(khandaq_av::updater::RULES_MAGIC) {
        return khandaq_av::updater::decode_rules(&bytes).map_err(|e| format!("{}: {e}", path.display()));
    }
    String::from_utf8(bytes).map_err(|_| format!("{} is not UTF-8", path.display()))
}

/// One rules text from the Forge set (licence-filtered) and our own extra rules.
fn build_rules(inputs: &ContentInputs) -> Result<Option<String>, String> {
    let mut text = String::new();
    if let Some(f) = &inputs.forge {
        let raw = read_rules(f)?;
        let filtered = khandaq_av::rules::filter_forge(&raw, false, false, false);
        for (src, n) in &filtered.dropped {
            println!("dropped for licence reasons: {} ({}, {n} rules)", src.name, src.license);
        }
        text.push_str(&filtered.text);
    }
    for f in &inputs.own_rules {
        let own = read_rules(f)?;
        let (_, blocks) = khandaq_av::rules::split_forge(&own);
        if blocks.is_empty() {
            return Err(format!("{}: own rules need a Forge-style header (Repository Name, Repository, LICENSE)", f.display()));
        }
        text.push('\n');
        text.push_str(&own);
    }
    if text.trim().is_empty() {
        return Ok(None);
    }
    // Every rule needs an author and a licence for the attribution index.
    let (_, blocks) = khandaq_av::rules::split_forge(&text);
    let authors: std::collections::HashMap<String, String> = khandaq_av::rules::rule_authors(&text).into_iter().collect();
    let mut names = BTreeSet::new();
    for b in &blocks {
        if b.source.license.trim().is_empty() {
            return Err(format!("rule set {} has no licence", b.source.name));
        }
        for r in &b.rules {
            if !names.insert(r.clone()) {
                return Err(format!("rule {r} is defined twice"));
            }
            if !authors.contains_key(r) {
                println!("warning: rule {r} has no author meta; attribution says \"unknown\"");
            }
        }
    }
    Ok(Some(text))
}

fn content(
    common: &Common,
    version: Option<String>,
    inputs: &ContentInputs,
    corpus: &[PathBuf],
    timestamp_key: Option<&Path>,
    bundle_out: Option<&Path>,
) -> Result<(), String> {
    if bundle_out.is_some() && timestamp_key.is_none() {
        return Err("--bundle needs --timestamp-key: an offline bundle carries the timestamp".into());
    }
    let keys = load_keys(&common.keys)?;
    let now = UtcTimestamp::now();
    let version = version.unwrap_or_else(|| now.strftime("%Y.%m.%d.1").to_string());
    let mut files: Vec<(Artifact, Vec<u8>)> = Vec::new();
    let rules = build_rules(inputs)?;
    let cfg = khandaq_av::config::AvConfig::default();
    if let Some(text) = &rules {
        let active = khandaq_av::content::test_compile(text, &cfg)?;
        println!("rules compile: {active} active with the built-in rules");
        let (mut a, _) = artifact_bytes("rules/forge.yar", text.as_bytes().to_vec());
        a.role = Some("rules".into());
        a.license = Some("per rule set (see attribution)".into());
        a.source = Some("YARA Forge (licence-filtered) and Al-Khandaq".into());
        // Only the encoded copy is written (see the module docs).
        let enc = khandaq_av::updater::encode_rules(text);
        a.encoded = Some(Encoded {
            encoding: ENCODING_KQRULES1.into(),
            path: "rules/forge.kqr".into(),
            size: enc.len() as u64,
            sha256: sha256_hex(&enc),
        });
        files.push((a, enc));
    }
    let mut hash_lists: Vec<(String, std::collections::HashMap<String, String>)> = Vec::new();
    for p in &inputs.iocs {
        let name = file_name(p)?;
        let bytes = read(p)?;
        let text = String::from_utf8_lossy(&bytes);
        let ok = match name.as_str() {
            "sslbl.csv" => !khandaq_av::ioc::parse_sslbl(&text).is_empty(),
            "feodo.csv" => !khandaq_av::ioc::parse_feodo(&text).is_empty(),
            n if n.ends_with(".sha256") => {
                let list = khandaq_av::ioc::parse_sha256_list(&text, n);
                let ok = !list.is_empty();
                hash_lists.push((name.clone(), list));
                ok
            }
            _ => return Err(format!("{name}: IOC files are sslbl.csv, feodo.csv or *.sha256")),
        };
        if !ok {
            return Err(format!("{name} holds no indicators"));
        }
        let (mut a, b) = artifact_bytes(&format!("iocs/{name}"), bytes);
        a.role = Some("ioc".into());
        a.license = Some("CC0-1.0".into());
        files.push((a, b));
    }
    for p in &inputs.sigma {
        let name = file_name(p)?;
        let bytes = read(p)?;
        let text = String::from_utf8(bytes.clone()).map_err(|_| format!("{name}: not UTF-8"))?;
        let mut set = khandaq_av::behaviour::ruleset::RuleSet::default();
        set.add_text(&name, &text, "publish", "", "windows");
        set.add_text(&name, &text, "publish", "", "linux");
        set.add_text(&name, &text, "publish", "", "macos");
        if let Some(problem) = set.problems.first() {
            return Err(format!("sigma {problem}"));
        }
        let licenses: std::collections::BTreeSet<String> = set.all().map(|r| r.license.clone()).collect();
        let (mut a, b) = artifact_bytes(&format!("sigma/{name}"), bytes);
        a.role = Some("sigma".into());
        a.license = Some(licenses.into_iter().collect::<Vec<_>>().join(", "));
        a.source = Some("Sigma behaviour rules (authors in each rule)".into());
        files.push((a, b));
    }
    for (role, path, license) in [
        ("kev", &inputs.kev, "CC0-1.0"),
        ("epss", &inputs.epss, "FIRST EPSS usage terms"),
        ("osv", &inputs.osv, "CC-BY-4.0 / per source"),
        ("loldrivers", &inputs.loldrivers, "Apache-2.0 (LOLDrivers, magicsword-io)"),
    ] {
        let Some(p) = path else { continue };
        let name = file_name(p)?;
        let bytes = read(p)?;
        if role == "kev" {
            let v: serde_json::Value = serde_json::from_slice(&bytes).map_err(|e| format!("{name}: {e}"))?;
            if v["vulnerabilities"].as_array().is_none_or(|a| a.is_empty()) {
                return Err(format!("{name} is not a KEV catalog"));
            }
        }
        let (mut a, b) = artifact_bytes(&format!("feeds/{name}"), bytes);
        a.role = Some(role.into());
        a.license = Some(license.into());
        files.push((a, b));
    }
    if files.is_empty() {
        return Err("nothing to publish".into());
    }

    // False-positive corpus: no bundle rule and no bundled hash may match a clean file.
    let hits = corpus_test(rules.as_deref(), &hash_lists, corpus)?;
    if !hits.is_empty() {
        for h in &hits {
            eprintln!("FALSE POSITIVE: {h}");
        }
        return Err(format!("{} false positives in the corpus: nothing was signed", hits.len()));
    }

    let artifacts: Vec<Artifact> = files.iter().map(|(a, _)| a.clone()).collect();
    let m = manifest(common, Kind::Content, &version, now, artifacts)?;
    let dir = common.out.join("content").join(&common.channel);
    for (a, b) in &files {
        // Encoded artifacts are stored at their encoded path only.
        let path = a.encoded.as_ref().map_or(&a.path, |e| &e.path);
        write(&dir.join(local(path)), b)?;
    }
    sign_into(&dir, &m, &keys, &load_rotations(&common.rotations)?)?;
    if let Some(t) = timestamp_key {
        timestamp(Kind::Content, &dir, &[t.to_path_buf()], None, 7, &[], now)?;
    }
    if let Some(out) = bundle_out {
        bundle(Kind::Content, &dir, out, &[], false)?;
    }
    Ok(())
}

fn artifact_bytes(path: &str, bytes: Vec<u8>) -> (Artifact, Vec<u8>) {
    let a = Artifact {
        path: path.into(),
        size: bytes.len() as u64,
        sha256: sha256_hex(&bytes),
        platform: None,
        package: None,
        version: None,
        authenticode_subject: None,
        role: None,
        license: None,
        source: None,
        encoded: None,
    };
    (a, bytes)
}

/// Scans every file under `corpus` with the bundle's rules (built-in rules
/// have their own corpus test) and its hash lists. Returns the hits.
fn corpus_test(
    rules: Option<&str>,
    hash_lists: &[(String, std::collections::HashMap<String, String>)],
    corpus: &[PathBuf],
) -> Result<Vec<String>, String> {
    let engine = match rules {
        Some(text) => {
            let f = khandaq_av::rules::filter_forge(text, false, false, false);
            Some(khandaq_av::engine::Engine::compile(Some((&f.text, f.index)))?)
        }
        None => None,
    };
    let mut scanner = engine
        .as_ref()
        .map(|e| e.scanner(khandaq_av::engine::ScanOptions { max_size: 64 * 1024 * 1024, ..khandaq_av::engine::ScanOptions::default() }));
    let mut hits = Vec::new();
    let mut scanned = 0usize;
    for root in corpus {
        if !root.exists() {
            return Err(format!("corpus {} does not exist", root.display()));
        }
        for entry in walkdir::WalkDir::new(root).into_iter().filter_map(Result::ok).filter(|e| e.file_type().is_file()) {
            let path = entry.path();
            let Ok(data) = fs::read(path) else { continue };
            if data.len() > 64 * 1024 * 1024 {
                continue;
            }
            scanned += 1;
            let sha = sha256_hex(&data);
            for (list, entries) in hash_lists {
                if entries.contains_key(&sha) {
                    hits.push(format!("{} is listed in {list}", path.display()));
                }
            }
            if let Some(s) = scanner.as_mut() {
                let r = s.scan_file_bytes(path, &data);
                for d in r.detections.iter().filter(|d| d.info.namespace == khandaq_av::rules::FORGE_NAMESPACE) {
                    hits.push(format!("{}: rule {} ({})", path.display(), d.info.rule, d.info.source));
                }
            }
        }
    }
    if scanned == 0 {
        return Err("the false-positive corpus holds no readable files".into());
    }
    println!("false-positive corpus: {scanned} files, {} hits", hits.len());
    Ok(hits)
}

#[allow(clippy::too_many_arguments)]
fn resign(
    kind: Kind,
    dir: &Path,
    keys: &[PathBuf],
    sequence: u64,
    valid_days: i64,
    rollout: Option<u8>,
    halt: Option<bool>,
    rotations: &[PathBuf],
) -> Result<(), String> {
    let keys = load_keys(keys)?;
    let mut m: Manifest = serde_json::from_slice(&read(&dir.join("manifest.json"))?).map_err(|e| e.to_string())?;
    if m.kind != kind {
        return Err(format!("{} holds a {} manifest", dir.display(), m.kind));
    }
    if sequence <= m.sequence {
        return Err(format!("--sequence must be above the current {}", m.sequence));
    }
    if !(1..=365).contains(&valid_days) {
        return Err("--valid-days must be 1 to 365".into());
    }
    let now = UtcTimestamp::now();
    m.sequence = sequence;
    m.issued_at = now;
    m.expires_at = now + TimeDelta::days(valid_days);
    if let Some(p) = rollout {
        if p > 100 {
            return Err("--rollout is a percentage".into());
        }
        m.rollout.percent = p;
    }
    if let Some(h) = halt {
        m.rollout.halt = h;
    }
    sign_into(dir, &m, &keys, &load_rotations(rotations)?)
}

/// A KQK2 statement signed by every key in `keys`.
#[allow(clippy::too_many_arguments)]
fn rotate(
    role: Role,
    sequence: u64,
    valid_days: i64,
    add: &[String],
    retire: &[String],
    reset: bool,
    keys: &[PathBuf],
    now: UtcTimestamp,
) -> Result<String, String> {
    if !(1..=400).contains(&valid_days) {
        return Err("--valid-days must be 1 to 400".into());
    }
    if add.is_empty() && retire.is_empty() && !reset {
        return Err("give --add, --retire or --reset".into());
    }
    for k in add {
        khandaq_update::PublicKey::from_base64(k, false).ok_or_else(|| format!("--add {k:?} is not a base64 Ed25519 public key"))?;
    }
    for id in retire {
        if id.len() != 8 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("--retire {id:?} is not a key id (8 hex digits)"));
        }
    }
    let keys = load_keys(keys)?;
    let stmt = sig::Rotation {
        schema: sig::ROTATION_SCHEMA,
        role,
        sequence,
        issued_at: now,
        expires_at: now + TimeDelta::days(valid_days),
        add: add.to_vec(),
        retire: retire.iter().map(|s| s.to_ascii_lowercase()).collect(),
        reset,
    };
    let signers: Vec<&SigningKey> = keys.iter().collect();
    eprintln!(
        "# {role} keys, statement {sequence}: add {}, retire {}{}; signed by {}",
        add.len(),
        retire.len(),
        if reset { ", reset" } else { "" },
        keys.iter().map(|k| k.public().id()).collect::<Vec<_>>().join(", ")
    );
    if (reset || !retire.is_empty()) && keys.len() < 2 {
        eprintln!("note: retiring or resetting needs the recovery key (or two pinned {role} keys) among --key, or agents refuse it");
    }
    Ok(sig::rotation_line(&signers, &stmt))
}

/// Signs `<dir>/timestamp.json(.sig)` for the manifest in `dir`.
fn timestamp(
    kind: Kind,
    dir: &Path,
    keys: &[PathBuf],
    sequence: Option<u64>,
    valid_days: i64,
    rotations: &[PathBuf],
    now: UtcTimestamp,
) -> Result<(), String> {
    if !(1..=8).contains(&valid_days) {
        return Err("--valid-days must be 1 to 8".into());
    }
    let keys = load_keys(keys)?;
    let bytes = read(&dir.join("manifest.json"))?;
    let m: Manifest = serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", dir.join("manifest.json").display()))?;
    if m.kind != kind {
        return Err(format!("{} holds a {} manifest", dir.display(), m.kind));
    }
    let sequence = sequence.unwrap_or_else(|| now.timestamp().max(1) as u64);
    let ts = Timestamp::new(kind, &m.channel, sequence, (now, now + TimeDelta::days(valid_days)), &bytes, m.sequence);
    let ts_bytes = ts.to_bytes();
    let signers: Vec<&SigningKey> = keys.iter().collect();
    let sig_text = sig::timestamp_signature_file(&signers, kind, &ts_bytes, &load_rotations(rotations)?);
    write(&dir.join("timestamp.json"), &ts_bytes)?;
    write(&dir.join("timestamp.json.sig"), sig_text.as_bytes())?;
    println!(
        "Timestamped {kind} {} (manifest sequence {}) with sequence {sequence}, key {}, until {}",
        m.version,
        m.sequence,
        signers.iter().map(|k| k.public().id()).collect::<Vec<_>>().join(", "),
        ts.expires_at.to_rfc3339()
    );
    Ok(())
}

/// The four signed files of a channel folder.
fn channel_files(dir: &Path) -> Result<(Vec<u8>, String, Vec<u8>, String), String> {
    let text = |name: &str| String::from_utf8(read(&dir.join(name))?).map_err(|_| format!("{name} is not text"));
    let ts = dir.join("timestamp.json");
    if !ts.is_file() {
        return Err(format!("{} is missing: run `khandaq-publish timestamp` first", ts.display()));
    }
    Ok((read(&dir.join("manifest.json"))?, text("manifest.json.sig")?, read(&ts)?, text("timestamp.json.sig")?))
}

fn local(rel: &str) -> PathBuf {
    rel.split('/').collect()
}

/// An artifact with an `encoded` entry (`e`), from a channel folder: the
/// encoded file (checked) when present, else the plain file (checked) and
/// encoded here, which must give the signed encoded hash. Returns
/// (encoded, plain), both checked against the manifest; plain stays in memory.
fn encoded_from(dir: &Path, a: &Artifact, e: &Artifact) -> Result<(Vec<u8>, Vec<u8>), String> {
    let at = |x: &Artifact, err: khandaq_update::Error| format!("{}: {err}", x.path);
    let enc_path = dir.join(local(&e.path));
    let enc = if enc_path.is_file() {
        let enc = read(&enc_path)?;
        khandaq_update::verify_bytes(e, &enc).map_err(|err| at(e, err))?;
        enc
    } else {
        let plain = read(&dir.join(local(&a.path)))?;
        khandaq_update::verify_bytes(a, &plain).map_err(|err| at(a, err))?;
        let text = String::from_utf8(plain).map_err(|_| format!("{}: not UTF-8", a.path))?;
        let enc = khandaq_av::updater::encode_rules(&text);
        khandaq_update::verify_bytes(e, &enc).map_err(|err| at(e, err))?;
        enc
    };
    let plain = khandaq_av::updater::decode_rules(&enc).map_err(|err| format!("{}: {err}", e.path))?.into_bytes();
    khandaq_update::verify_bytes(a, &plain).map_err(|err| format!("{} (decoded from {}): {err}", a.path, e.path))?;
    Ok((enc, plain))
}

/// Packs a channel folder into `.kqrelease` / `.kqbundle`. Content files
/// with an encoded copy go in encoded only, unless `legacy_plain`.
fn bundle(kind: Kind, dir: &Path, out: &Path, platforms: &[String], legacy_plain: bool) -> Result<(), String> {
    let (manifest, signature, ts, ts_sig) = channel_files(dir)?;
    let m: Manifest = serde_json::from_slice(&manifest).map_err(|e| e.to_string())?;
    if m.kind != kind {
        return Err(format!("{} holds a {} manifest", dir.display(), m.kind));
    }
    let want = match kind {
        Kind::Release => khandaq_update::bundle::RELEASE_EXTENSION,
        Kind::Content => khandaq_update::bundle::EXTENSION,
    };
    if out.extension().and_then(|e| e.to_str()) != Some(want) {
        return Err(format!("a {kind} bundle is a .{want} file"));
    }
    let mut files = Vec::new();
    for a in &m.artifacts {
        if kind == Kind::Release && !platforms.is_empty() && !a.platform.as_ref().is_some_and(|p| platforms.contains(p)) {
            continue;
        }
        if let Some(e) = a.encoded_known() {
            let (enc, plain) = encoded_from(dir, a, &e)?;
            files.push((e.path.clone(), enc));
            if legacy_plain {
                files.push((a.path.clone(), plain));
            }
            continue;
        }
        let bytes = read(&dir.join(local(&a.path)))?;
        khandaq_update::verify_bytes(a, &bytes).map_err(|e| format!("{}: {e}", a.path))?;
        files.push((a.path.clone(), bytes));
    }
    if files.is_empty() {
        return Err("no artifact matches --platform".into());
    }
    let entries: Vec<(&str, &[u8])> = files.iter().map(|(p, b)| (p.as_str(), b.as_slice())).collect();
    let signed = Signed { manifest: &manifest, signature: &signature, timestamp: &ts, timestamp_signature: &ts_sig };
    let f = fs::File::create(out).map_err(|e| format!("{}: {e}", out.display()))?;
    khandaq_update::bundle::write(f, signed, &entries).map_err(|e| e.to_string())?;
    println!("Offline bundle: {} ({} {}, {} files)", out.display(), kind, m.version, files.len());
    Ok(())
}

/// Refuses keys that must never sign release files: the licence keys built
/// into this tool and any key pinned for updates.
fn refuse_wrong_key(key: &SigningKey) -> Result<(), String> {
    let licence_keys = khandaq_licence::keys::release().into_iter().chain(std::iter::once(khandaq_licence::keys::development()));
    refuse_licence_key(key, licence_keys)?;
    let id = key.public().to_base64();
    let update = [Role::Release, Role::Content, Role::Timestamp]
        .into_iter()
        .flat_map(khandaq_update::keys::pinned)
        .chain(khandaq_update::keys::recovery())
        .any(|k| k.to_base64() == id);
    if update {
        return Err("this is a pinned update key; sign release files with the release-file key".into());
    }
    Ok(())
}

fn refuse_licence_key(key: &SigningKey, licence_keys: impl IntoIterator<Item = khandaq_licence::PublicKey>) -> Result<(), String> {
    if licence_keys.into_iter().any(|k| k.to_base64() == key.public().to_base64()) {
        return Err("this is a licence key; sign release files with the release-file key".into());
    }
    Ok(())
}

fn sign_files(key: &Path, files: &[PathBuf]) -> Result<(), String> {
    let mut keys = load_keys(std::slice::from_ref(&key.to_path_buf()))?;
    let key = keys.remove(0);
    refuse_wrong_key(&key)?;
    for f in files {
        let sig = khandaq_licence::files::sign(&key, &file_name(f)?, &read(f)?);
        let out = PathBuf::from(format!("{}.sig", f.display()));
        write(&out, sig.as_bytes())?;
        println!("{} (key {})", out.display(), key.public().id());
    }
    Ok(())
}

fn verify_files(keys: &Path, files: &[PathBuf]) -> Result<(), String> {
    let pubs = khandaq_licence::files::parse_keys(&String::from_utf8_lossy(&read(keys)?));
    if pubs.is_empty() {
        return Err(format!("{} holds no public key", keys.display()));
    }
    for f in files {
        let sig_path = PathBuf::from(format!("{}.sig", f.display()));
        let sig = String::from_utf8(read(&sig_path)?).map_err(|_| format!("{} is not text", sig_path.display()))?;
        let k = khandaq_licence::files::verify(&pubs, &file_name(f)?, &read(f)?, &sig)
            .map_err(|e| format!("{}: {e} (not signed by a key in {})", f.display(), keys.display()))?;
        println!("OK: {} signed by key {}", f.display(), k.id());
    }
    Ok(())
}

fn read_pubs(path: &Path) -> Result<Vec<khandaq_update::PublicKey>, String> {
    let pubs = khandaq_update::keys::parse(&String::from_utf8_lossy(&read(path)?));
    if pubs.is_empty() {
        return Err(format!("{} holds no public key", path.display()));
    }
    Ok(pubs)
}

fn verify(
    kind: Kind,
    dir: &Path,
    channel: &str,
    keys: &Path,
    timestamp_keys: &Path,
    recovery: Option<&Path>,
    present_only: bool,
) -> Result<(), String> {
    let keys = Keys {
        targets: read_pubs(keys)?,
        timestamp: read_pubs(timestamp_keys)?,
        recovery: recovery.map(read_pubs).transpose()?.unwrap_or_default(),
    };
    let (manifest, signature, ts, ts_sig) = channel_files(dir)?;
    let signed = Signed { manifest: &manifest, signature: &signature, timestamp: &ts, timestamp_signature: &ts_sig };
    let a = khandaq_update::verify(signed, &keys, &Default::default(), khandaq_update::Expect::online(kind, channel, UtcTimestamp::now()))
        .map_err(|e| e.to_string())?;
    let mut skipped = 0usize;
    for art in &a.manifest.artifacts {
        let plain = dir.join(local(&art.path));
        // An encoded copy is checked, decoded in memory and the result
        // checked; a plain copy next to it (the server) is checked as well.
        let encoded = art.encoded_known().filter(|e| dir.join(local(&e.path)).is_file());
        if let Some(e) = &encoded {
            encoded_from(dir, art, e)?;
        }
        if encoded.is_some() && !plain.exists() {
            continue;
        }
        if present_only && !plain.exists() {
            skipped += 1;
            continue;
        }
        khandaq_update::verify_file(art, &plain).map_err(|e| format!("{}: {e}", art.path))?;
    }
    println!(
        "OK: {kind} {} sequence {}, key {}, timestamp key {} fresh until {}, expires {}, rollout {} %{}{}, {} artifacts verified{}",
        a.manifest.version,
        a.manifest.sequence,
        a.key_id,
        a.timestamp_key_id,
        a.fresh_until.map(|t| t.to_rfc3339()).unwrap_or_default(),
        a.manifest.expires_at.to_rfc3339(),
        a.manifest.rollout.percent,
        if a.manifest.rollout.halt { " (HALTED)" } else { "" },
        if a.manifest.security { ", security release" } else { "" },
        a.manifest.artifacts.len() - skipped,
        if skipped > 0 { format!(" ({skipped} not in this folder, skipped)") } else { String::new() }
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn package_arguments_keep_windows_drive_letters() {
        assert_eq!(rejoin_drive("C", &[r"\out\a.msi:Akhund Baba"]), (r"C:\out\a.msi".into(), Some("Akhund Baba".into())));
        assert_eq!(rejoin_drive("C", &[r"\out\a.msi"]), (r"C:\out\a.msi".into(), None));
        assert_eq!(rejoin_drive("out/a.deb", &[]), ("out/a.deb".into(), None));
        assert_eq!(rejoin_drive("a.msi", &["Akhund Baba"]), ("a.msi".into(), Some("Akhund Baba".into())));
    }

    fn key_file(dir: &Path, name: &str) -> (SigningKey, PathBuf) {
        let (k, text) = SigningKey::generate().unwrap();
        let p = dir.join(name);
        std::fs::write(&p, text).unwrap();
        (k, p)
    }

    #[test]
    fn release_timestamp_bundle_and_rotation_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let (rk, rkey) = key_file(d, "release.key");
        let (tk, tkey) = key_file(d, "timestamp.key");
        let (_, recovery_key) = key_file(d, "recovery.key");
        let pkg = d.join("AlKhandaq-1.1.0-x64.msi");
        std::fs::write(&pkg, b"new package").unwrap();
        let deb = d.join("khandaq_1.1.0_amd64.deb");
        std::fs::write(&deb, b"deb package").unwrap();
        let out = d.join("channel");
        let common = Common {
            keys: vec![rkey.clone()],
            channel: "beta".into(),
            sequence: 5,
            valid_days: 180,
            rollout: 10,
            rotations: vec![],
            out: out.clone(),
        };
        let packages = [format!("windows-x86_64:msi:{}", pkg.display()), format!("linux-x86_64:deb:{}", deb.display())];
        release(&common, "1.1.0", (Some("1.0.0".into()), None, None, true), &packages, &[]).unwrap();
        let ch = out.join("beta");
        // Not yet timestamped: verify and bundle say what is missing.
        let pubs = |k: &SigningKey, name: &str| {
            let p = d.join(name);
            std::fs::write(
                &p,
                format!(
                    "# test
{}
",
                    k.public().to_base64()
                ),
            )
            .unwrap();
            p
        };
        let (rpub, tpub) = (pubs(&rk, "release.pub"), pubs(&tk, "timestamp.pub"));
        assert!(verify(Kind::Release, &ch, "beta", &rpub, &tpub, None, false).unwrap_err().contains("timestamp"));
        timestamp(Kind::Release, &ch, std::slice::from_ref(&tkey), Some(1000), 7, &[], UtcTimestamp::now()).unwrap();
        verify(Kind::Release, &ch, "beta", &rpub, &tpub, None, false).unwrap();
        // A Windows-only mirror: the .deb is missing; --present-only still checks the rest.
        let deb_copy = std::fs::read(ch.join("1.1.0").join("khandaq_1.1.0_amd64.deb")).unwrap();
        std::fs::remove_file(ch.join("1.1.0").join("khandaq_1.1.0_amd64.deb")).unwrap();
        assert!(verify(Kind::Release, &ch, "beta", &rpub, &tpub, None, false).is_err());
        verify(Kind::Release, &ch, "beta", &rpub, &tpub, None, true).unwrap();
        std::fs::write(ch.join("1.1.0").join("AlKhandaq-1.1.0-x64.msi"), b"tampered").unwrap();
        assert!(verify(Kind::Release, &ch, "beta", &rpub, &tpub, None, true).is_err(), "present files are still checked");
        std::fs::write(ch.join("1.1.0").join("AlKhandaq-1.1.0-x64.msi"), b"new package").unwrap();
        std::fs::write(ch.join("1.1.0").join("khandaq_1.1.0_amd64.deb"), deb_copy).unwrap();
        assert!(verify(Kind::Release, &ch, "beta", &tpub, &rpub, None, false).is_err(), "roles are not interchangeable");
        assert!(timestamp(Kind::Release, &ch, std::slice::from_ref(&tkey), None, 9, &[], UtcTimestamp::now()).is_err(), "at most 8 days");
        assert!(timestamp(Kind::Content, &ch, std::slice::from_ref(&tkey), None, 7, &[], UtcTimestamp::now()).is_err(), "wrong kind");

        // A Windows-only offline release bundle.
        let file = d.join("AlKhandaq-1.1.0.kqrelease");
        bundle(Kind::Release, &ch, &file, &["windows-x86_64".into()], false).unwrap();
        assert!(bundle(Kind::Release, &ch, &d.join("x.kqbundle"), &[], false).is_err(), "extension follows the kind");
        let b = khandaq_update::bundle::Bundle::open(&file).unwrap();
        let keys = Keys { targets: vec![rk.public()], timestamp: vec![tk.public()], recovery: vec![] };
        let a = khandaq_update::verify(
            b.signed(),
            &keys,
            &Default::default(),
            khandaq_update::Expect::online(Kind::Release, "beta", UtcTimestamp::now()),
        )
        .unwrap();
        assert!(a.manifest.security);
        assert_eq!(a.manifest.rollout.percent, 10);
        let (win, linux): (Vec<_>, Vec<_>) = a.manifest.artifacts.iter().partition(|x| x.platform.as_deref() == Some("windows-x86_64"));
        assert!(b.has(win[0]) && !b.has(linux[0]));

        // Rotation: the release key adds a key; retiring needs the recovery key.
        let (new, _) = key_file(d, "new.key");
        let add = rotate(Role::Release, 1, 180, &[new.public().to_base64()], &[], false, std::slice::from_ref(&rkey), UtcTimestamp::now())
            .unwrap();
        assert!(add.starts_with("KQK2.") && add.matches('.').count() == 2);
        let retire =
            rotate(Role::Release, 2, 180, &[], &[rk.public().id()], false, &[rkey.clone(), recovery_key], UtcTimestamp::now()).unwrap();
        assert_eq!(retire.matches('.').count(), 3, "two signatures");
        assert!(rotate(Role::Release, 3, 180, &[], &[], false, std::slice::from_ref(&rkey), UtcTimestamp::now()).is_err());
        assert!(rotate(Role::Release, 3, 401, &["x".into()], &[], false, &[rkey], UtcTimestamp::now()).is_err());
    }

    #[test]
    fn release_files_sign_and_verify() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let (k, key) = key_file(d, "files.key");
        let sums = d.join("SHA256SUMS-windows.txt");
        std::fs::write(
            &sums,
            "00  AlKhandaq.msi
",
        )
        .unwrap();
        sign_files(&key, std::slice::from_ref(&sums)).unwrap();
        let pubf = d.join("release-files.pub");
        std::fs::write(
            &pubf,
            format!(
                "# test
{}
",
                k.public().to_base64()
            ),
        )
        .unwrap();
        verify_files(&pubf, std::slice::from_ref(&sums)).unwrap();
        std::fs::write(
            &sums,
            "11  AlKhandaq.msi
",
        )
        .unwrap();
        assert!(verify_files(&pubf, std::slice::from_ref(&sums)).is_err(), "changed after signing");
        let licence = d.join("dev.key");
        let (licence_signer, licence_key) = khandaq_licence::SigningKey::generate().unwrap();
        std::fs::write(&licence, licence_key).unwrap();
        let licence_signer_as_update = load_keys(&[licence]).unwrap().remove(0);
        assert!(refuse_licence_key(&licence_signer_as_update, [licence_signer.public()]).unwrap_err().contains("licence key"));
    }

    const OWN: &str = "/*\n * YARA Rule Set\n * Repository Name: Al-Khandaq extra\n * Repository: https://akhundbaba.af\n *\n * LICENSE\n *\n * MIT License\n */\nrule KQ_PUBLISH_TEST\n{\n\tmeta:\n\t\tauthor = \"Al-Khandaq\"\n\tstrings:\n\t\t$a = \"kq-publish-marker\"\n\tcondition:\n\t\t$a\n}\n";

    #[test]
    fn the_corpus_test_catches_a_rule_and_a_hash() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("clean.txt"), b"nothing to see").unwrap();
        assert!(corpus_test(Some(OWN), &[], &[dir.path().to_path_buf()]).unwrap().is_empty());
        std::fs::write(dir.path().join("hit.txt"), b"xx kq-publish-marker xx").unwrap();
        let hits = corpus_test(Some(OWN), &[], &[dir.path().to_path_buf()]).unwrap();
        assert_eq!(hits.len(), 1, "{hits:?}");
        let sha = sha256_hex(b"nothing to see");
        let list = std::collections::HashMap::from([(sha, "x".to_string())]);
        let hits = corpus_test(None, &[("bad.sha256".into(), list)], &[dir.path().to_path_buf()]).unwrap();
        assert_eq!(hits.len(), 1);
        assert!(corpus_test(None, &[], &[dir.path().join("missing")]).is_err());
    }

    /// No plain rule text on the signing machine or in the offline bundle:
    /// only `rules/forge.kqr`, which the manifest names as the `encoded` copy
    /// of the plain `rules/forge.yar` older agents download.
    #[test]
    fn content_is_written_and_bundled_encoded_only() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let (ck, ckey) = key_file(d, "content.key");
        let (tk, tkey) = key_file(d, "timestamp.key");
        let pubs = |k: &SigningKey, name: &str| {
            let p = d.join(name);
            std::fs::write(&p, format!("{}\n", k.public().to_base64())).unwrap();
            p
        };
        let (cpub, tpub) = (pubs(&ck, "content.pub"), pubs(&tk, "timestamp.pub"));
        // The input rules arrive encoded too (fetch_feeds.py).
        let own = d.join("own.kqr");
        std::fs::write(&own, khandaq_av::updater::encode_rules(OWN)).unwrap();
        let kev = d.join("cisa_kev.json");
        std::fs::write(&kev, br#"{"vulnerabilities":[{"cveID":"CVE-2026-0001"}]}"#).unwrap();
        let corpus = d.join("corpus");
        std::fs::create_dir_all(&corpus).unwrap();
        std::fs::write(corpus.join("clean.txt"), b"nothing to see").unwrap();
        let out = d.join("out");
        let common = Common {
            keys: vec![ckey],
            channel: "stable".into(),
            sequence: 7,
            valid_days: 180,
            rollout: 100,
            rotations: vec![],
            out: out.clone(),
        };
        let inputs = ContentInputs {
            forge: None,
            own_rules: vec![own],
            iocs: vec![],
            sigma: vec![],
            kev: Some(kev),
            epss: None,
            osv: None,
            loldrivers: None,
        };
        let file = d.join("2026.11.19.1.kqbundle");
        content(&common, Some("2026.11.19.1".into()), &inputs, &[corpus], Some(&tkey), Some(&file)).unwrap();

        let ch = out.join("content").join("stable");
        assert!(ch.join("rules").join("forge.kqr").is_file());
        assert!(!ch.join("rules").join("forge.yar").exists());
        let plain_on_disk = |root: &Path| -> Vec<PathBuf> {
            let mut hits = vec![];
            let mut stack = vec![root.to_path_buf()];
            while let Some(p) = stack.pop() {
                for e in std::fs::read_dir(&p).unwrap() {
                    let p = e.unwrap().path();
                    if p.is_dir() {
                        stack.push(p);
                    } else if std::fs::read(&p).unwrap().windows(17).any(|w| w == b"kq-publish-marker") {
                        hits.push(p);
                    }
                }
            }
            hits
        };
        assert_eq!(plain_on_disk(&out), Vec::<PathBuf>::new());
        let m: Manifest = serde_json::from_slice(&std::fs::read(ch.join("manifest.json")).unwrap()).unwrap();
        let rules = m.artifacts.iter().find(|a| a.role.as_deref() == Some("rules")).unwrap();
        assert_eq!(rules.path, "rules/forge.yar", "agents up to 1.0.2 read this path");
        let e = rules.encoded_known().unwrap();
        assert_eq!(e.path, "rules/forge.kqr");
        verify(Kind::Content, &ch, "stable", &cpub, &tpub, None, false).unwrap();

        // The bundle holds the encoded copy only, and verifies like the channel.
        let mut b = khandaq_update::bundle::Bundle::open(&file).unwrap();
        let keys = Keys { targets: vec![ck.public()], timestamp: vec![tk.public()], recovery: vec![] };
        let expect = khandaq_update::Expect::online(Kind::Content, "stable", UtcTimestamp::now());
        let a = khandaq_update::verify(b.signed(), &keys, &Default::default(), expect).unwrap();
        let rules = a.manifest.artifacts.iter().find(|a| a.role.as_deref() == Some("rules")).unwrap();
        let khandaq_update::bundle::Entry::Encoded(enc) = b.read_entry(rules).unwrap() else { panic!("plain rules in the bundle") };
        let text = khandaq_av::updater::decode_rules(&enc).unwrap();
        khandaq_update::verify_bytes(rules, text.as_bytes()).unwrap();
        assert!(text.contains("KQ_PUBLISH_TEST"));
        assert!(b.read(rules).is_err(), "no plain entry");

        // --legacy-plain adds the plain entry for agents up to 1.0.2.
        let legacy = d.join("legacy.kqbundle");
        bundle(Kind::Content, &ch, &legacy, &[], true).unwrap();
        let mut b = khandaq_update::bundle::Bundle::open(&legacy).unwrap();
        assert_eq!(b.read(rules).unwrap(), text.as_bytes());

        // The server holds the plain file next to it: both are checked.
        std::fs::write(ch.join("rules").join("forge.yar"), text.as_bytes()).unwrap();
        verify(Kind::Content, &ch, "stable", &cpub, &tpub, None, false).unwrap();
        std::fs::write(ch.join("rules").join("forge.yar"), b"rule swapped { condition: true }").unwrap();
        assert!(verify(Kind::Content, &ch, "stable", &cpub, &tpub, None, false).is_err());
        // A folder with only the plain file (as the server, or pulled before
        // 1.0.3) still bundles encoded: encoding it gives the signed hash.
        std::fs::write(ch.join("rules").join("forge.yar"), text.as_bytes()).unwrap();
        std::fs::remove_file(ch.join("rules").join("forge.kqr")).unwrap();
        let again = d.join("again.kqbundle");
        bundle(Kind::Content, &ch, &again, &[], false).unwrap();
        let mut b = khandaq_update::bundle::Bundle::open(&again).unwrap();
        assert_eq!(b.read_entry(rules).unwrap(), khandaq_update::bundle::Entry::Encoded(enc.clone()));
        // A tampered encoded copy is refused before it is decoded.
        let mut bad = enc.clone();
        *bad.last_mut().unwrap() ^= 1;
        std::fs::write(ch.join("rules").join("forge.kqr"), &bad).unwrap();
        assert!(verify(Kind::Content, &ch, "stable", &cpub, &tpub, None, false).is_err());
        assert!(bundle(Kind::Content, &ch, &d.join("bad.kqbundle"), &[], false).is_err());
    }

    #[test]
    fn rule_sets_need_headers_and_unique_names() {
        let dir = tempfile::tempdir().unwrap();
        let own = dir.path().join("own.yar");
        std::fs::write(&own, OWN).unwrap();
        let inputs = ContentInputs {
            forge: None,
            own_rules: vec![own.clone()],
            iocs: vec![],
            sigma: vec![],
            kev: None,
            epss: None,
            osv: None,
            loldrivers: None,
        };
        assert!(build_rules(&inputs).unwrap().unwrap().contains("KQ_PUBLISH_TEST"));
        let twice = ContentInputs { own_rules: vec![own.clone(), own.clone()], ..inputs };
        assert!(build_rules(&twice).unwrap_err().contains("twice"));
        std::fs::write(&own, "rule bare { condition: false }").unwrap();
        let bare = ContentInputs {
            forge: None,
            own_rules: vec![own],
            iocs: vec![],
            sigma: vec![],
            kev: None,
            epss: None,
            osv: None,
            loldrivers: None,
        };
        assert!(build_rules(&bare).unwrap_err().contains("header"));
    }
}
