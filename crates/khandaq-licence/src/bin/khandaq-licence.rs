//! `khandaq-licence`: makes the signing key and issues licences. Runs on the
//! issuer's offline machine only; never part of an installer.
//!
//! ```text
//! khandaq-licence keygen --out E:\licence-signing.key
//! khandaq-licence issue --key E:\licence-signing.key --to "Ministry of Example" --days 30 --out example.lic
//! khandaq-licence issue --key E:\licence-signing.key --to "Kabul office PC-17" --days 90 --machine 1A2B3-...
//! khandaq-licence batch --key E:\licence-signing.key --count 100 --prefix "Al-Khandaq offline" --days 30 --activate-within 365 --out-dir E:\licences
//! khandaq-licence inspect example.lic
//!
//! # Release files (a separate key; docs/release-signing.md):
//! khandaq-licence keygen --files --out E:\release-files.key
//! khandaq-licence sign-file --key E:\release-files.key dist\SHA256SUMS-windows.txt
//! khandaq-licence verify-file --keys packaging\keys\release-files.pub dist\SHA256SUMS-windows.txt
//! ```

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use khandaq_licence::{Licence, SigningKey, Standing, feature, keys};
use khandaq_time::{Date, TimeDelta, UtcTimestamp};

/// Longest licence the tool issues. Short licences are the point: a leaked
/// key runs out on its own.
const MAX_DAYS: i64 = 3650;
/// `--features` default: every organisation feature (`feature::ORG`).
const ORG_FEATURES: &str = "org.fleet,org.reports,org.policy,org.mirror";

#[derive(Parser)]
#[command(name = "khandaq-licence", version, about = "Issue Al-Khandaq licences (offline issuer tool)")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Make a new signing key. Prints the public key for keys/release.pub
    /// (or, with --files, for packaging/keys/release-files.pub).
    Keygen {
        /// A release-file signing key (SHA256SUMS), not a licence key.
        #[arg(long)]
        files: bool,
        /// Where to write the private key. Refuses to overwrite.
        #[arg(long)]
        out: PathBuf,
    },
    /// Sign a licence.
    Issue {
        /// The private key file from `keygen`.
        #[arg(long)]
        key: PathBuf,
        /// Licensee: the organisation or person, shown in the app.
        #[arg(long)]
        to: String,
        /// Valid for this many days from now.
        #[arg(long, conflicts_with = "until", required_unless_present = "until")]
        days: Option<i64>,
        /// Valid until the end of this day (UTC), YYYY-MM-DD.
        #[arg(long)]
        until: Option<Date>,
        /// Start the --days at first install instead of now; the licence must be
        /// installed within this many days.
        #[arg(long, requires = "days", value_name = "DAYS")]
        activate_within: Option<i64>,
        /// Organisation features to grant, comma separated: org.fleet, org.reports,
        /// org.policy, org.mirror. Default: all four. (Personal use needs no licence.)
        #[arg(long, value_delimiter = ',', default_value = ORG_FEATURES)]
        features: Vec<String>,
        /// Limit the licence to one machine: the code `khandaq licence` shows there.
        #[arg(long)]
        machine: Option<String>,
        /// Write a .lic file instead of printing the key.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Sign many numbered licences at once, one .lic file each plus an index.csv.
    Batch {
        #[arg(long)]
        key: PathBuf,
        /// How many licences.
        #[arg(long)]
        count: u32,
        /// Licensee of each, followed by its number: "<prefix> #001".
        #[arg(long)]
        prefix: String,
        /// Days each licence runs.
        #[arg(long)]
        days: i64,
        /// Start the days at first install; each must be installed within this many days.
        #[arg(long, value_name = "DAYS")]
        activate_within: Option<i64>,
        /// As for `issue`. Default: all four organisation features.
        #[arg(long, value_delimiter = ',', default_value = ORG_FEATURES)]
        features: Vec<String>,
        /// Folder for the files; must not exist yet.
        #[arg(long)]
        out_dir: PathBuf,
    },
    /// Sign a release file (SHA256SUMS-*.txt) with the release-file key; writes FILE.sig.
    SignFile {
        #[arg(long)]
        key: PathBuf,
        file: PathBuf,
    },
    /// Check FILE.sig against the public keys in a .pub file.
    VerifyFile {
        /// packaging/keys/release-files.pub, or the copy published with the release.
        #[arg(long)]
        keys: PathBuf,
        file: PathBuf,
        /// The signature, if not FILE.sig.
        #[arg(long)]
        sig: Option<PathBuf>,
    },
    /// Decode and check a licence key or .lic file against the keys this build trusts.
    Inspect {
        /// A .lic file, or the key itself.
        licence: String,
    },
}

fn main() -> ExitCode {
    let result = match Cli::parse().command {
        Command::Keygen { out, files: false } => keygen(&out),
        Command::Keygen { out, files: true } => keygen_files(&out),
        Command::SignFile { key, file } => sign_file(&key, &file),
        Command::VerifyFile { keys, file, sig } => verify_file(&keys, &file, sig.as_deref()),
        Command::Issue { key, to, days, until, activate_within, features, machine, out } => {
            issue(&key, to, Term { days, until, activate_within }, features, machine, out.as_deref())
        }
        Command::Batch { key, count, prefix, days, activate_within, features, out_dir } => {
            batch(&key, count, &prefix, Term { days: Some(days), until: None, activate_within }, features, &out_dir)
        }
        Command::Inspect { licence } => inspect(&licence),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Like `keygen`, for the release-file key, which must never be a licence key.
fn keygen_files(out: &Path) -> Result<(), String> {
    let (key, text) = SigningKey::generate().map_err(|e| e.to_string())?;
    let text = text.replace(
        "licence signing key. SECRET: anyone with this file can issue licences.",
        "RELEASE-FILE signing key. SECRET: anyone with this file can sign releases.",
    );
    write_new(out, text.as_bytes())?;
    println!("Private key written to {} (key id {}).", out.display(), key.public().id());
    println!("Keep it offline and back it up; anyone who has it can sign releases.\n");
    println!("Public key, for packaging/keys/release-files.pub (NOT keys/release.pub):\n{}", key.public().to_base64());
    Ok(())
}

fn write_new(out: &Path, bytes: &[u8]) -> Result<(), String> {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(out)
        .and_then(|mut f| std::io::Write::write_all(&mut f, bytes))
        .map_err(|e| format!("cannot write {}: {e}", out.display()))
}

fn file_name(file: &Path) -> Result<String, String> {
    file.file_name().and_then(|n| n.to_str()).map(str::to_owned).ok_or_else(|| format!("{} has no file name", file.display()))
}

fn sign_file(key: &Path, file: &Path) -> Result<(), String> {
    let text = std::fs::read_to_string(key).map_err(|e| format!("cannot read {}: {e}", key.display()))?;
    let signer = SigningKey::from_file_text(&text).map_err(|e| e.to_string())?;
    if keys::release().iter().any(|k| k.to_base64() == signer.public().to_base64())
        || keys::development().to_base64() == signer.public().to_base64()
    {
        return Err("this is a licence key; sign release files with the release-file key (keygen --files)".into());
    }
    let contents = std::fs::read(file).map_err(|e| format!("cannot read {}: {e}", file.display()))?;
    let sig = khandaq_licence::files::sign(&signer, &file_name(file)?, &contents);
    let out = PathBuf::from(format!("{}.sig", file.display()));
    // Re-signing replaces an older signature of the same file.
    std::fs::write(&out, sig).map_err(|e| format!("cannot write {}: {e}", out.display()))?;
    println!("{} (key {})", out.display(), signer.public().id());
    Ok(())
}

fn verify_file(keys_file: &Path, file: &Path, sig: Option<&Path>) -> Result<(), String> {
    let keys = khandaq_licence::files::parse_keys(
        &std::fs::read_to_string(keys_file).map_err(|e| format!("cannot read {}: {e}", keys_file.display()))?,
    );
    if keys.is_empty() {
        return Err(format!("{} lists no public key", keys_file.display()));
    }
    let sig_path = sig.map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from(format!("{}.sig", file.display())));
    let sig_text = std::fs::read_to_string(&sig_path).map_err(|e| format!("cannot read {}: {e}", sig_path.display()))?;
    let contents = std::fs::read(file).map_err(|e| format!("cannot read {}: {e}", file.display()))?;
    let key = khandaq_licence::files::verify(&keys, &file_name(file)?, &contents, &sig_text).map_err(|e| match e {
        khandaq_licence::Error::Signature => {
            format!("{}: NOT signed by any key in {} (or changed since signing)", file.display(), keys_file.display())
        }
        e => format!("{}: {e}", file.display()),
    })?;
    println!("OK: {} is signed by key {}", file.display(), key.id());
    Ok(())
}

fn keygen(out: &Path) -> Result<(), String> {
    let (key, text) = SigningKey::generate().map_err(|e| e.to_string())?;
    // create_new: never replace an existing key by accident.
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(out)
        .and_then(|mut f| std::io::Write::write_all(&mut f, text.as_bytes()))
        .map_err(|e| format!("cannot write {}: {e}", out.display()))?;
    let public = key.public();
    println!("Private key written to {} (key id {}).", out.display(), public.id());
    println!("Keep it offline and back it up; anyone who has it can issue licences.\n");
    println!("Public key, for crates/khandaq-licence/keys/release.pub:\n{}", public.to_base64());
    Ok(())
}

/// How long a licence runs.
struct Term {
    days: Option<i64>,
    until: Option<Date>,
    activate_within: Option<i64>,
}

fn load_signer(key: &Path) -> Result<SigningKey, String> {
    let text = std::fs::read_to_string(key).map_err(|e| format!("cannot read {}: {e}", key.display()))?;
    let signer = SigningKey::from_file_text(&text).map_err(|e| e.to_string())?;
    let public = signer.public();
    if !keys::release().iter().any(|k| k.to_base64() == public.to_base64()) {
        eprintln!(
            "warning: key {} is not in keys/release.pub of this build; release builds that do not list it will refuse these licences",
            public.id()
        );
    }
    Ok(signer)
}

fn build(licensee: String, term: &Term, features: &[String], machine: Option<String>) -> Result<Licence, String> {
    let licensee = licensee.trim().to_owned();
    if licensee.is_empty() || licensee.chars().any(char::is_control) || licensee.chars().count() > 200 {
        return Err("the licensee must be one line of at most 200 characters".into());
    }
    let issued = UtcTimestamp::now();
    let (expires, valid_days) = match (term.days, term.until, term.activate_within) {
        (Some(d), _, _) if !(1..=MAX_DAYS).contains(&d) => return Err(format!("--days must be between 1 and {MAX_DAYS}")),
        (Some(_), _, Some(w)) if !(1..=MAX_DAYS).contains(&w) => {
            return Err(format!("--activate-within must be between 1 and {MAX_DAYS}"));
        }
        // Installable until `w` days from now, then `d` days from install.
        (Some(d), _, Some(w)) => (issued + TimeDelta::days(w + d), Some(u32::try_from(d).expect("checked range"))),
        (Some(d), _, None) => (issued + TimeDelta::days(d), None),
        (None, Some(day), _) => (UtcTimestamp::from_civil(day.at(23, 59, 59, 0)).expect("valid time"), None),
        (None, None, _) => return Err("give --days or --until".into()),
    };
    if expires <= issued || expires > issued + TimeDelta::days(2 * MAX_DAYS) {
        return Err(format!("the expiry must be in the future and at most {MAX_DAYS} days away"));
    }
    let machine = match machine {
        Some(m) => Some(khandaq_licence::normalize_machine_code(&m).ok_or("--machine is not a machine code (20 hex digits)")?),
        None => None,
    };
    let mut features: Vec<String> = features.iter().map(|f| f.trim().to_owned()).filter(|f| !f.is_empty()).collect();
    features.sort();
    features.dedup();
    // A misspelt name would sign a licence that grants nothing. `fix` is still
    // accepted: agents older than 1.0 turn fixes off without it.
    if let Some(unknown) = features.iter().find(|f| !feature::ORG.contains(&f.as_str()) && *f != feature::LEGACY_FIX) {
        return Err(format!("unknown feature {unknown:?}; the features are {ORG_FEATURES}"));
    }
    Ok(Licence { id: khandaq_licence::new_id().map_err(|e| e.to_string())?, licensee, issued, expires, features, machine, valid_days })
}

/// A .lic file: comment lines saying what it is, then the key.
fn lic_file(licence: &Licence, signed: &str) -> String {
    let term = match licence.valid_days {
        Some(d) => {
            format!("{d} days from first install; install by {}", (licence.expires - TimeDelta::days(i64::from(d))).strftime("%Y-%m-%d"))
        }
        None => format!("valid until {} UTC", licence.expires.strftime("%Y-%m-%d %H:%M")),
    };
    format!(
        "# Al-Khandaq licence for {}\n# id {}, {term}{}\n{signed}\n",
        licence.licensee,
        licence.id,
        licence.machine.as_ref().map(|m| format!(", machine {m}")).unwrap_or_default()
    )
}

fn issue(
    key: &Path,
    licensee: String,
    term: Term,
    features: Vec<String>,
    machine: Option<String>,
    out: Option<&Path>,
) -> Result<(), String> {
    let signer = load_signer(key)?;
    let licence = build(licensee, &term, &features, machine)?;
    let signed = signer.sign(&licence);
    eprintln!("{}", describe(&licence));
    match out {
        Some(path) => {
            std::fs::write(path, lic_file(&licence, &signed)).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
            eprintln!("Written to {}", path.display());
        }
        None => println!("{signed}"),
    }
    Ok(())
}

fn batch(key: &Path, count: u32, prefix: &str, term: Term, features: Vec<String>, out_dir: &Path) -> Result<(), String> {
    if !(1..=10_000).contains(&count) {
        return Err("--count must be between 1 and 10000".into());
    }
    let signer = load_signer(key)?;
    std::fs::create_dir(out_dir).map_err(|e| format!("cannot create {} (it must not exist yet): {e}", out_dir.display()))?;
    let width = count.to_string().len().max(3);
    let mut index = String::from("number,licensee,id,file,days,install_by,ends_at_latest,assigned_to\n");
    for n in 1..=count {
        let licensee = format!("{} #{n:0width$}", prefix.trim());
        let licence = build(licensee, &term, &features, None)?;
        let signed = signer.sign(&licence);
        let file = format!("licence-{n:0width$}.lic");
        std::fs::write(out_dir.join(&file), lic_file(&licence, &signed)).map_err(|e| format!("cannot write {file}: {e}"))?;
        let install_by = licence.valid_days.map_or(licence.expires, |d| licence.expires - TimeDelta::days(i64::from(d)));
        let _ = writeln!(
            index,
            "{n},\"{}\",{},{file},{},{},{},",
            licence.licensee.replace('"', "\"\""),
            licence.id,
            licence.valid_days.map(|d| d.to_string()).unwrap_or_default(),
            install_by.strftime("%Y-%m-%d"),
            licence.expires.strftime("%Y-%m-%d")
        );
    }
    std::fs::write(out_dir.join("index.csv"), index).map_err(|e| format!("cannot write index.csv: {e}"))?;
    println!("{count} licences written to {} (index.csv lists them; fill in assigned_to).", out_dir.display());
    Ok(())
}

fn inspect(arg: &str) -> Result<(), String> {
    let text = if Path::new(arg).is_file() {
        std::fs::read_to_string(arg).map_err(|e| format!("cannot read {arg}: {e}"))?
    } else {
        arg.to_owned()
    };
    match khandaq_licence::verify_trusted(&text) {
        Ok(v) => {
            println!("{}", describe(&v.licence));
            let key = if v.key.development { " (DEVELOPMENT key: release builds refuse it)" } else { "" };
            println!("Signed by key {}{key}", v.key.id);
            let standing = match v.licence.standing(UtcTimestamp::now(), None, None) {
                Standing::Valid => "valid",
                Standing::Grace => "expired, in the grace period",
                Standing::Expired => "expired",
                Standing::NotYetValid => "not valid yet",
                // No machine given here, so a bound licence shows this.
                Standing::OtherMachine => "limited to one machine (see above)",
            };
            println!("Now: {standing}");
            Ok(())
        }
        Err(e) => {
            if let Ok(l) = khandaq_licence::peek(&text) {
                eprintln!("Unverified content:\n{}", describe(&l));
            }
            Err(e.to_string())
        }
    }
}

fn describe(l: &Licence) -> String {
    let granted = l.granted();
    let features = match (l.features.is_empty(), granted.is_empty()) {
        (true, _) => "none".to_owned(),
        (false, true) => format!("{} (grants no organisation feature)", l.features.join(", ")),
        (false, false) if l.features.iter().any(|f| f == feature::LEGACY_FIX) => {
            format!("{} (issued before feature flags: grants {})", l.features.join(", "), granted.join(", "))
        }
        (false, false) => l.features.join(", "),
    };
    format!(
        "Licensee: {}\nId:       {}\nIssued:   {}\nExpires:  {} (grace until {}){}\nFeatures: {features}\nMachine:  {}",
        l.licensee,
        l.id,
        l.issued.strftime("%Y-%m-%d %H:%M UTC"),
        l.expires.strftime("%Y-%m-%d %H:%M UTC"),
        l.grace_until(None).strftime("%Y-%m-%d"),
        l.valid_days
            .map(|d| format!("\nTerm:     {d} days from first install (the expiry above is the latest possible end)"))
            .unwrap_or_default(),
        l.machine.as_deref().unwrap_or("any")
    )
}
