//! `sw.eol` on Linux: end-of-life runtimes installed with apt (Python 2,
//! OpenSSL 1.x, Java releases out of support).

use std::collections::BTreeMap;
use std::time::Duration;

use khandaq_core::{Check, CheckContext, CheckError, CheckMeta, Domain, Finding, Severity, Status, Targets};

use super::debversion;
use super::dpkg::DpkgPackage;

/// Newest Java feature release as of the last review (2026-10-31: JDK 27,
/// September 2026). Non-LTS releases older than this get no more updates.
const LATEST_JAVA: u32 = 27;

/// One end-of-life product line found among installed packages.
#[derive(Debug, Clone, PartialEq)]
pub struct EolHit {
    /// E.g. "Python 2.7", "OpenSSL 1.1", "Java 7".
    pub line: String,
    pub summary: String,
    /// Translation key of `summary`; its one argument `product` is `line`.
    pub summary_key: &'static str,
    pub status: Status,
    pub severity: Severity,
    pub ended: &'static str,
    pub remediation: &'static str,
    pub packages: Vec<String>,
}

fn python2(name: &str) -> bool {
    matches!(name, "python2" | "python2-minimal" | "python-is-python2" | "python2-dev")
        || name.starts_with("python2.")
        || name.starts_with("libpython2.")
}

/// `libssl1.1` -> "1.1", `libssl1.0.0` -> "1.0".
fn openssl1(name: &str) -> Option<&'static str> {
    let rest = name.strip_prefix("libssl1.")?;
    if rest.starts_with('1') {
        Some("1.1")
    } else if rest.starts_with('0') {
        Some("1.0")
    } else {
        None
    }
}

/// Java feature release of a JRE/JDK package: `openjdk-11-jre-headless`,
/// `temurin-17-jdk`, `zulu8-ca`, `oracle-java8-installer`, `jdk-21`.
fn java_major(name: &str) -> Option<u32> {
    let digits = |s: &str| -> Option<u32> {
        let n: String = s.chars().take_while(char::is_ascii_digit).collect();
        n.parse().ok()
    };
    if let Some(rest) = name.strip_prefix("openjdk-").or_else(|| name.strip_prefix("temurin-")).or_else(|| name.strip_prefix("jdk-")) {
        let major = digits(rest)?;
        let tail = &rest[major.to_string().len()..];
        return (tail.is_empty() || tail.starts_with("-j")).then_some(major);
    }
    if let Some(rest) = name.strip_prefix("zulu").or_else(|| name.strip_prefix("oracle-java")) {
        let major = digits(rest)?;
        return rest[major.to_string().len()..].starts_with('-').then_some(major);
    }
    None
}

fn java_is_lts(major: u32) -> bool {
    major == 8 || major == 11 || (major >= 17 && (major - 17).is_multiple_of(4))
}

/// End-of-life lines among `pkgs`, given the Ubuntu `VERSION_ID` and whether
/// Ubuntu Pro (ESM) updates are in use.
pub fn assess(pkgs: &[DpkgPackage], release: &str, pro: bool) -> Vec<EolHit> {
    let mut py: Vec<String> = Vec::new();
    let mut ssl: BTreeMap<&'static str, Vec<String>> = BTreeMap::new();
    let mut java: BTreeMap<u32, Vec<String>> = BTreeMap::new();
    for p in pkgs {
        if python2(&p.name) {
            py.push(p.name.clone());
        } else if let Some(line) = openssl1(&p.name) {
            ssl.entry(line).or_default().push(p.name.clone());
        } else if let Some(major) = java_major(&p.name) {
            java.entry(major).or_default().push(p.name.clone());
        }
    }

    let mut out = Vec::new();
    if !py.is_empty() {
        out.push(EolHit {
            line: "Python 2.7".into(),
            summary: "Python 2.7 is end-of-life and no longer gets security fixes".into(),
            summary_key: "sum.sw.eol.found",
            status: Status::Fail,
            severity: Severity::Medium,
            ended: "2020-01-01",
            remediation: "Move scripts to Python 3 and remove Python 2: sudo apt purge python2* libpython2*",
            packages: py,
        });
    }

    // Before 22.04 OpenSSL 1.1 is the release's own system library, which
    // Canonical still patches through ESM; on later releases it is a leftover
    // nothing patches.
    let system_openssl1 = debversion::compare(release, "22.04").is_lt();
    for (line, packages) in ssl {
        let hit = if system_openssl1 {
            EolHit {
                line: format!("OpenSSL {line}"),
                summary: if pro {
                    format!("System OpenSSL {line} is past upstream end-of-life; fixes come only from Ubuntu Pro (ESM)")
                } else {
                    format!("System OpenSSL {line} is past upstream end-of-life and this release gets no fixes without Ubuntu Pro")
                },
                summary_key: if pro { "sum.sw.eol.openssl_system_pro" } else { "sum.sw.eol.openssl_system" },
                status: Status::Warn,
                severity: if pro { Severity::Low } else { Severity::Medium },
                ended: "OpenSSL 1.1.1: 2023-09-11; 1.0.2: 2019-12-31",
                remediation: "Upgrade to a newer Ubuntu LTS (OpenSSL 3), or keep Ubuntu Pro ESM enabled.",
                packages,
            }
        } else {
            EolHit {
                line: format!("OpenSSL {line}"),
                summary: format!("OpenSSL {line} library from an older release is installed and gets no security fixes"),
                summary_key: "sum.sw.eol.openssl_leftover",
                status: Status::Fail,
                severity: Severity::High,
                ended: "OpenSSL 1.1.1: 2023-09-11; 1.0.2: 2019-12-31",
                remediation: "Remove the old library (sudo apt purge libssl1.*) and rebuild or replace whatever needed it.",
                packages,
            }
        };
        out.push(hit);
    }

    for (major, packages) in java {
        let (status, severity, ended) = if major <= 7 {
            (Status::Fail, Severity::High, "Java 7: 2015-04 (public updates)")
        } else if !java_is_lts(major) && major < LATEST_JAVA {
            (Status::Fail, Severity::Medium, "non-LTS Java releases get updates only until the next release (6 months)")
        } else {
            continue;
        };
        out.push(EolHit {
            line: format!("Java {major}"),
            summary: format!("Java {major} is end-of-life and no longer gets security fixes"),
            summary_key: "sum.sw.eol.found",
            status,
            severity,
            ended,
            remediation: "Install a supported LTS Java (17, 21 or 25) and remove the old runtime.",
            packages,
        });
    }
    out
}

pub struct LinuxEndOfLife {
    meta: CheckMeta,
}

impl LinuxEndOfLife {
    pub fn new() -> Self {
        Self {
            meta: CheckMeta {
                id: "sw.eol",
                title: "End-of-life software",
                domain: Domain::Software,
                targets: Targets::LINUX,
                severity: Severity::High,
                description: "Flags end-of-life runtimes installed with apt: Python 2, OpenSSL 1.x and unsupported Java releases.",
                requires_admin: false,
                interval: Duration::from_secs(6 * 60 * 60),
            },
        }
    }

    fn findings(&self, hits: &[EolHit], total: usize) -> Vec<Finding> {
        if hits.is_empty() {
            return vec![
                self.meta
                    .pass(format!("None of {total} installed packages is a known end-of-life runtime"))
                    .key("sum.sw.eol.none_linux", &[("n", &total.to_string())]),
            ];
        }
        hits.iter()
            .map(|h| {
                let key = h.summary_key;
                let mut f = self.meta.finding(h.status, h.summary.clone()).key(key, &[("product", &h.line)]);
                f.severity = h.severity;
                f.evidence("product", &h.line)
                    .evidence("packages", h.packages.join(" "))
                    .evidence("support_ended", h.ended)
                    .remediation(h.remediation)
            })
            .collect()
    }
}

impl Check for LinuxEndOfLife {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    fn run(&self, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        if !cfg!(target_os = "linux") {
            return Ok(vec![self.meta.not_applicable("Linux-only check").key("sum.common.linux_only", &[])]);
        }
        let pkgs = match super::dpkg::read() {
            Ok(p) => p,
            Err(e) => {
                return Ok(vec![
                    self.meta
                        .not_applicable(format!("No dpkg database (not a Debian/Ubuntu system): {e}"))
                        .key("sum.sw.eol.no_dpkg", &[("error", &e.to_string())]),
                ]);
            }
        };
        let (pro, _) = super::osv::pro_state(&pkgs);
        let hits = assess(&pkgs, &ctx.platform.version, pro);
        Ok(self.findings(&hits, pkgs.len()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pkgs(names: &[&str]) -> Vec<DpkgPackage> {
        names
            .iter()
            .map(|n| DpkgPackage {
                name: n.to_string(),
                version: "1-1".into(),
                arch: "amd64".into(),
                source_name: n.to_string(),
                source_version: "1-1".into(),
                maintainer: None,
            })
            .collect()
    }

    #[test]
    fn java_package_names() {
        assert_eq!(java_major("openjdk-11-jre-headless"), Some(11));
        assert_eq!(java_major("openjdk-8-jdk"), Some(8));
        assert_eq!(java_major("temurin-17-jdk"), Some(17));
        assert_eq!(java_major("zulu21-ca-jdk-headless"), Some(21));
        assert_eq!(java_major("oracle-java8-installer"), Some(8));
        assert_eq!(java_major("jdk-21"), Some(21));
        assert_eq!(java_major("openjdk-11-jre-headless"), Some(11));
        assert_eq!(java_major("jdk-common"), None);
        assert_eq!(java_major("openjdk-11"), Some(11));
        assert_eq!(java_major("openjdk-11a-foo"), None);
        assert!(java_is_lts(8) && java_is_lts(21) && java_is_lts(25) && java_is_lts(29));
        assert!(!java_is_lts(19) && !java_is_lts(26));
    }

    #[test]
    fn flags_eol_runtimes_on_noble() {
        let installed = pkgs(&[
            "python2.7-minimal",
            "libpython2.7-stdlib",
            "python3.12",
            "libssl1.1",
            "libssl3t64",
            "openjdk-7-jre",
            "openjdk-11-jre-headless",
            "openjdk-11-jdk",
            "openjdk-19-jdk",
            "openjdk-21-jdk",
            "openjdk-27-jdk",
        ]);
        let hits = assess(&installed, "24.04", false);
        let lines: Vec<(&str, Status, Severity)> = hits.iter().map(|h| (h.line.as_str(), h.status, h.severity)).collect();
        assert_eq!(
            lines,
            [
                ("Python 2.7", Status::Fail, Severity::Medium),
                ("OpenSSL 1.1", Status::Fail, Severity::High),
                ("Java 7", Status::Fail, Severity::High),
                ("Java 19", Status::Fail, Severity::Medium),
            ]
        );
        assert_eq!(hits[0].packages, ["python2.7-minimal", "libpython2.7-stdlib"]);
    }

    #[test]
    fn system_openssl_on_focal_is_a_warning() {
        let installed = pkgs(&["libssl1.1"]);
        let hit = &assess(&installed, "20.04", false)[0];
        assert_eq!((hit.status, hit.severity), (Status::Warn, Severity::Medium));
        let hit = &assess(&installed, "20.04", true)[0];
        assert_eq!((hit.status, hit.severity), (Status::Warn, Severity::Low));
        assert!(hit.summary.contains("Ubuntu Pro"));
    }

    #[test]
    fn findings_pass_when_clean() {
        let check = LinuxEndOfLife::new();
        let f = check.findings(&[], 1234);
        assert_eq!(f[0].status, Status::Pass);
        let hits = assess(&pkgs(&["python2"]), "22.04", false);
        let f = check.findings(&hits, 1);
        assert_eq!((f[0].status, f[0].severity), (Status::Fail, Severity::Medium));
        assert_eq!(f[0].evidence["packages"], "python2");
    }
}
