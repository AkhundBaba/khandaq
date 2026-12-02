//! Installed Debian packages, read straight from `/var/lib/dpkg/status`
//! (no `dpkg-query` subprocess).

use crate::inventory::{InstalledApp, Origin, PackageInfo};

pub const STATUS_PATH: &str = "/var/lib/dpkg/status";

/// One installed binary package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DpkgPackage {
    pub name: String,
    pub version: String,
    pub arch: String,
    /// `Source:` package, or the binary name when absent.
    pub source_name: String,
    /// Version from `Source: name (version)`, else the binary version.
    pub source_version: String,
    pub maintainer: Option<String>,
}

impl DpkgPackage {
    pub fn to_app(&self) -> InstalledApp {
        InstalledApp {
            name: self.name.clone(),
            version: Some(self.version.clone()),
            publisher: self.maintainer.clone(),
            source: Origin::Dpkg.as_str().to_string(),
            origin: Origin::Dpkg,
            package: Some(PackageInfo {
                arch: Some(self.arch.clone()),
                source_name: Some(self.source_name.clone()),
                source_version: Some(self.source_version.clone()),
            }),
            ..InstalledApp::default()
        }
    }
}

/// Packages whose `Status:` says they are installed (`install ok installed`
/// or `hold ok installed`). Removed-but-configured (`rc`), half-installed
/// and similar entries are skipped.
pub fn parse_status(text: &str) -> Vec<DpkgPackage> {
    let text = text.replace("\r\n", "\n");
    let mut out = Vec::new();
    for stanza in text.split("\n\n") {
        let field = |key: &str| -> Option<&str> {
            stanza.lines().find_map(|line| {
                let (k, v) = line.split_once(':')?;
                (!line.starts_with([' ', '\t']) && k.eq_ignore_ascii_case(key)).then(|| v.trim())
            })
        };
        let (Some(name), Some(version), Some(status)) = (field("Package"), field("Version"), field("Status")) else {
            continue;
        };
        if status.split_whitespace().nth(2) != Some("installed") {
            continue;
        }
        let (source_name, source_version) = match field("Source") {
            Some(src) => match src.split_once('(') {
                Some((n, v)) => (n.trim(), v.trim_end_matches(')').trim()),
                None => (src, version),
            },
            None => (name, version),
        };
        out.push(DpkgPackage {
            name: name.to_string(),
            version: version.to_string(),
            arch: field("Architecture").unwrap_or("").to_string(),
            source_name: source_name.to_string(),
            source_version: source_version.to_string(),
            maintainer: field("Maintainer").map(|m| m.split_once('<').map_or(m, |(n, _)| n).trim().to_string()),
        });
    }
    out
}

/// Reads and parses the live dpkg database. `Err` when it is unreadable
/// (not a Debian-family system).
#[cfg(target_os = "linux")]
pub fn read() -> Result<Vec<DpkgPackage>, String> {
    std::fs::read_to_string(STATUS_PATH).map(|text| parse_status(&text)).map_err(|e| format!("{STATUS_PATH}: {e}"))
}

#[cfg(not(target_os = "linux"))]
pub fn read() -> Result<Vec<DpkgPackage>, String> {
    Err("dpkg is only read on Linux".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_installed_packages_with_source() {
        let pkgs = parse_status(include_str!("../../tests/fixtures/dpkg_status"));
        let names: Vec<&str> = pkgs.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(
            names,
            ["libssl3t64", "openssh-client", "bash", "python2.7-minimal", "openjdk-11-jre-headless", "libc6", "held-pkg", "libssl1.1"]
        );

        let ssl = &pkgs[0];
        assert_eq!(ssl.version, "3.0.13-0ubuntu3.4");
        assert_eq!(ssl.arch, "amd64");
        assert_eq!((ssl.source_name.as_str(), ssl.source_version.as_str()), ("openssl", "3.0.13-0ubuntu3.4"));
        assert_eq!(ssl.maintainer.as_deref(), Some("Ubuntu Developers"));

        // Source with its own version (binNMU-style rebuild).
        let ssh = &pkgs[1];
        assert_eq!((ssh.source_name.as_str(), ssh.source_version.as_str()), ("openssh", "1:9.6p1-3ubuntu13.4"));
        assert_eq!(ssh.version, "1:9.6p1-3ubuntu13.4build1");

        // No Source field: the binary name is the source.
        let bash = &pkgs[2];
        assert_eq!((bash.source_name.as_str(), bash.source_version.as_str()), ("bash", "5.2.21-2ubuntu4"));

        let app = bash.to_app();
        assert_eq!(app.origin, Origin::Dpkg);
        assert_eq!(app.source, "dpkg");
        assert_eq!(app.package.unwrap().arch.as_deref(), Some("amd64"));
    }

    #[test]
    fn tolerates_garbage() {
        assert!(parse_status("").is_empty());
        assert!(parse_status("Package: x\nStatus: install ok installed\n").is_empty()); // no version
    }
}
