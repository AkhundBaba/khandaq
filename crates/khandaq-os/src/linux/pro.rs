//! Ubuntu release support window, Ubuntu Pro / ESM and Livepatch.
//!
//! Support windows follow Canonical's published policy: LTS releases (even
//! year, April) get 5 years of standard security maintenance and 10 years
//! with Expanded Security Maintenance (ESM, part of Ubuntu Pro); interim
//! releases get 9 months. Canonical announces exact end dates per release
//! (usually end of May for LTS), so dates here are close but approximate.

use khandaq_core::{Check, CheckMeta, Finding, Severity, Status};
use khandaq_time::Date;
use serde_json::Value;

use super::{Spec, probe};
use crate::util::with_severity;

/// Warn this many days before standard support ends.
pub const EOL_WARN_DAYS: i64 = 180;

pub fn checks() -> Vec<Box<dyn Check>> {
    vec![
        Spec {
            id: "os.update.release_support",
            title: "Ubuntu release support",
            severity: Severity::High,
            description: "The Ubuntu release must still receive security updates: standard support, or ESM through Ubuntu Pro once standard support ends.",
            requires_admin: false,
            interval_mins: 6 * 60,
            wsl_skip: None,
        }
        .build(probe!(live::release_support)),
        Spec {
            id: "os.update.ubuntu_pro",
            title: "Ubuntu Pro / ESM",
            severity: Severity::Low,
            description: "Ubuntu Pro's esm-infra and esm-apps services deliver security fixes for main after standard support and for universe packages at all times.",
            requires_admin: false,
            interval_mins: 6 * 60,
            wsl_skip: None,
        }
        .build(probe!(live::ubuntu_pro)),
        Spec {
            id: "os.update.livepatch",
            title: "Canonical Livepatch",
            severity: Severity::Info,
            description: "Livepatch applies critical kernel fixes without a reboot.",
            requires_admin: false,
            interval_mins: 6 * 60,
            wsl_skip: Some("WSL runs Microsoft's kernel, which Livepatch does not cover"),
        }
        .build(probe!(live::livepatch)),
    ]
}

/// An Ubuntu `VERSION_ID` such as "24.04".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Release {
    pub year: i32,
    pub month: u32,
}

impl Release {
    pub fn parse(version_id: &str) -> Option<Self> {
        let (yy, mm) = version_id.trim().split_once('.')?;
        let yy: i32 = yy.parse().ok()?;
        let month: u32 = mm.get(..2).unwrap_or(mm).parse().ok()?;
        (1..=12).contains(&month).then_some(Self { year: 2000 + yy, month })
    }

    pub fn is_lts(self) -> bool {
        self.month == 4 && self.year % 2 == 0
    }

    fn start(self) -> Date {
        khandaq_time::date(self.year, self.month, 1).expect("validated month")
    }

    /// Last day of standard security maintenance.
    pub fn standard_end(self) -> Date {
        // LTS: end of May five years on; interim: nine months after release.
        if self.is_lts() { last_day_before(self.start(), 62) } else { last_day_before(self.start(), 10) }
    }

    /// Last day of ESM (LTS only).
    pub fn esm_end(self) -> Option<Date> {
        self.is_lts().then(|| last_day_before(self.start(), 122))
    }

    pub fn label(self) -> String {
        format!("{:02}.{:02}{}", self.year % 100, self.month, if self.is_lts() { " LTS" } else { "" })
    }
}

/// The day before `start` plus `months`.
fn last_day_before(start: Date, months: u32) -> Date {
    let total = (u32::try_from(start.month()).expect("valid month") - 1) + months;
    let first = khandaq_time::date(i32::from(start.year()) + (total / 12) as i32, total % 12 + 1, 1).expect("valid date");
    first.yesterday().expect("valid date")
}

/// Parsed `pro status --format json`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProStatus {
    pub attached: bool,
    /// (service name, status) such as ("esm-infra", "enabled").
    pub services: Vec<(String, String)>,
}

impl ProStatus {
    pub fn service(&self, name: &str) -> Option<&str> {
        self.services.iter().find(|(n, _)| n == name).map(|(_, s)| s.as_str())
    }

    pub fn enabled(&self, name: &str) -> bool {
        self.service(name) == Some("enabled")
    }
}

pub fn parse_pro_status(json: &str) -> Option<ProStatus> {
    let v: Value = serde_json::from_str(json).ok()?;
    let services = v
        .get("services")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(|s| {
                    let name = s.get("name")?.as_str()?.to_string();
                    // Unattached machines list services without a status.
                    let status = s.get("status").and_then(Value::as_str).unwrap_or("disabled").to_string();
                    Some((name, status))
                })
                .collect()
        })
        .unwrap_or_default();
    Some(ProStatus { attached: v.get("attached").and_then(Value::as_bool).unwrap_or(false), services })
}

pub fn evaluate_release_support(meta: &CheckMeta, distro: Option<&str>, version_id: &str, today: Date, pro: Option<&ProStatus>) -> Finding {
    if distro != Some("ubuntu") {
        return meta
            .not_applicable("Release support data covers Ubuntu only")
            .key("sum.os.update.release_support.not_ubuntu", &[])
            .evidence("distro", distro.unwrap_or("unknown"));
    }
    let Some(release) = Release::parse(version_id) else {
        return meta
            .error(format!("Could not parse the Ubuntu version '{version_id}'"))
            .key("sum.os.update.release_support.bad_version", &[("version", version_id)]);
    };
    let label = release.label();
    let standard_end = release.standard_end();
    let esm_infra = pro.is_some_and(|p| p.enabled("esm-infra"));
    let finding = |status: Status, summary: String, key: &str, args: &[(&str, &str)]| {
        let mut f = meta
            .finding(status, summary)
            .key(key, args)
            .evidence("release", release.label())
            .evidence("standard_support_ends", standard_end)
            .evidence("esm_infra", if esm_infra { "enabled" } else { "not enabled" });
        if let Some(esm_end) = release.esm_end() {
            f = f.evidence("esm_ends", esm_end);
        }
        f.reference("https://ubuntu.com/about/release-cycle")
    };

    let days_left = i64::from((standard_end - today).get_days());
    if days_left >= 0 {
        if release.is_lts() && days_left <= EOL_WARN_DAYS && !esm_infra {
            return with_severity(
                finding(
                    Status::Warn,
                    format!("Ubuntu {} leaves standard support in {days_left} days", release.label()),
                    "sum.os.update.release_support.lts_ending",
                    &[("release", &label), ("days", &days_left.to_string())],
                )
                .remediation("Plan an upgrade with `do-release-upgrade`, or attach Ubuntu Pro (`sudo pro attach`) to keep receiving fixes through ESM."),
                Severity::Medium,
            );
        }
        if !release.is_lts() && days_left <= 60 {
            return with_severity(
                finding(
                    Status::Warn,
                    format!("Interim release Ubuntu {} reaches end of life in {days_left} days", release.label()),
                    "sum.os.update.release_support.interim_ending",
                    &[("release", &label), ("days", &days_left.to_string())],
                )
                .remediation("Upgrade to the next release with `do-release-upgrade` before support ends."),
                Severity::Medium,
            );
        }
        return finding(
            Status::Pass,
            format!("Ubuntu {} is in standard support", release.label()),
            "sum.os.update.release_support.standard",
            &[("release", &label)],
        );
    }

    match release.esm_end() {
        Some(esm_end) if today <= esm_end && esm_infra => {
            finding(
                Status::Pass,
                format!("Ubuntu {} is past standard support but covered by ESM until {esm_end}", release.label()),
                "sum.os.update.release_support.esm",
                &[("release", &label), ("date", &esm_end.to_string())],
            )
        }
        Some(esm_end) if today <= esm_end => finding(
            Status::Fail,
            format!("Ubuntu {} is out of standard support and ESM is not enabled, so it gets no security updates", release.label()),
            "sum.os.update.release_support.no_esm",
            &[("release", &label)],
        )
        .remediation("Attach Ubuntu Pro (`sudo pro attach`, free for personal use on up to 5 machines) to enable esm-infra, or upgrade with `do-release-upgrade`."),
        _ => finding(
            Status::Fail,
            format!("Ubuntu {} is past the end of all security maintenance", release.label()),
            "sum.os.update.release_support.eol",
            &[("release", &label)],
        )
        .remediation("Upgrade to a supported LTS release with `do-release-upgrade`, or reinstall."),
    }
}

pub fn evaluate_ubuntu_pro(meta: &CheckMeta, distro: Option<&str>, pro: Option<&ProStatus>) -> Finding {
    if distro != Some("ubuntu") {
        return meta.not_applicable("Ubuntu Pro applies to Ubuntu only").key("sum.os.update.ubuntu_pro.not_ubuntu", &[]);
    }
    let Some(pro) = pro else {
        return meta.not_applicable("The Ubuntu Pro client (`pro`) is not installed").key("sum.os.update.ubuntu_pro.no_client", &[]);
    };
    let state = |name: &str| pro.service(name).unwrap_or("unavailable").to_string();
    let base = |status: Status, summary: &str, key: &str, args: &[(&str, &str)]| {
        meta.finding(status, summary)
            .key(key, args)
            .evidence("attached", pro.attached)
            .evidence("esm_infra", state("esm-infra"))
            .evidence("esm_apps", state("esm-apps"))
    };
    if !pro.attached {
        return base(
            Status::Warn,
            "Ubuntu Pro is not attached; universe packages get no security fixes (esm-apps)",
            "sum.os.update.ubuntu_pro.not_attached",
            &[],
        )
        .remediation("Attach Ubuntu Pro with `sudo pro attach <token>` (free for personal use on up to 5 machines).");
    }
    let missing: Vec<&str> = ["esm-infra", "esm-apps"].into_iter().filter(|s| !pro.enabled(s)).collect();
    if missing.is_empty() {
        base(Status::Pass, "Ubuntu Pro is attached with esm-infra and esm-apps enabled", "sum.os.update.ubuntu_pro.ok", &[])
    } else {
        base(
            Status::Warn,
            &format!("Ubuntu Pro is attached but {} not enabled", missing.join(" and ")),
            "sum.os.update.ubuntu_pro.missing",
            &[("list", &missing.join(", ")), ("services", &missing.join(" "))],
        )
        .remediation(format!("Enable with `sudo pro enable {}`.", missing.join(" ")))
    }
}

pub fn evaluate_livepatch(meta: &CheckMeta, pro: Option<&ProStatus>) -> Finding {
    match pro.and_then(|p| p.service("livepatch")) {
        Some("enabled") => meta.pass("Livepatch is enabled").key("sum.os.update.livepatch.on", &[]),
        Some(state) => meta
            .pass("Livepatch is not enabled; kernel fixes need a reboot")
            .key("sum.os.update.livepatch.off", &[])
            .evidence("livepatch", state)
            .remediation("Optional: `sudo pro enable livepatch` on an attached machine."),
        None => {
            meta.not_applicable("Livepatch status is unavailable (no Ubuntu Pro client)").key("sum.os.update.livepatch.unavailable", &[])
        }
    }
}

#[cfg(target_os = "linux")]
mod live {
    use std::time::Duration;

    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};

    use super::{ProStatus, parse_pro_status};
    use crate::linux::sys;

    /// `pro status` (or the older `ua status`) as JSON; `None` when neither tool exists.
    /// Three checks need it; one scan runs it once (`runner::shared`), with a
    /// timeout under the runner's 30 s per-check limit.
    pub fn pro_status() -> Option<ProStatus> {
        khandaq_core::runner::shared("pro status --format json", || {
            ["pro", "ua"].into_iter().find_map(|tool| {
                let out = sys::run(tool, &["status", "--format", "json"], Duration::from_secs(20)).ok()?;
                parse_pro_status(&out.stdout)
            })
        })
    }

    pub fn release_support(meta: &CheckMeta, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let today = khandaq_time::Zoned::now().date();
        let pro = pro_status();
        Ok(vec![super::evaluate_release_support(meta, ctx.platform.distro.as_deref(), &ctx.platform.version, today, pro.as_ref())])
    }

    pub fn ubuntu_pro(meta: &CheckMeta, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        Ok(vec![super::evaluate_ubuntu_pro(meta, ctx.platform.distro.as_deref(), pro_status().as_ref())])
    }

    pub fn livepatch(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        Ok(vec![super::evaluate_livepatch(meta, pro_status().as_ref())])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::linux::tests::meta;

    fn d(y: i32, m: u32, day: u32) -> Date {
        khandaq_time::date(y, m, day).unwrap()
    }

    const UNATTACHED: &str = r#"{"attached": false, "services": [
        {"name": "esm-apps", "available": "yes", "description": "Expanded Security Maintenance for Applications"},
        {"name": "esm-infra", "available": "yes", "description": "Expanded Security Maintenance for Infrastructure"},
        {"name": "livepatch", "available": "yes", "description": "Canonical Livepatch service"}],
        "version": "32.3"}"#;

    const ATTACHED: &str = r#"{"attached": true, "services": [
        {"name": "esm-apps", "entitled": "yes", "status": "enabled"},
        {"name": "esm-infra", "entitled": "yes", "status": "enabled"},
        {"name": "fips", "entitled": "yes", "status": "disabled"},
        {"name": "livepatch", "entitled": "yes", "status": "enabled"}]}"#;

    #[test]
    fn release_windows() {
        let r = Release::parse("20.04").unwrap();
        assert!(r.is_lts());
        assert_eq!(r.standard_end(), d(2025, 5, 31));
        assert_eq!(r.esm_end(), Some(d(2030, 5, 31)));
        let interim = Release::parse("25.10").unwrap();
        assert!(!interim.is_lts());
        assert_eq!(interim.standard_end(), d(2026, 7, 31));
        assert_eq!(interim.esm_end(), None);
        assert_eq!(Release::parse("26.04").unwrap().standard_end(), d(2031, 5, 31));
        assert_eq!(Release::parse("bookworm"), None);
    }

    #[test]
    fn pro_json() {
        let p = parse_pro_status(UNATTACHED).unwrap();
        assert!(!p.attached);
        assert_eq!(p.service("esm-infra"), Some("disabled"));
        let p = parse_pro_status(ATTACHED).unwrap();
        assert!(p.attached && p.enabled("esm-infra") && p.enabled("livepatch") && !p.enabled("fips"));
        assert_eq!(parse_pro_status("not json"), None);
    }

    #[test]
    fn release_support_decisions() {
        let m = meta(Severity::High);
        let today = d(2026, 10, 31);
        let unattached = parse_pro_status(UNATTACHED).unwrap();
        let attached = parse_pro_status(ATTACHED).unwrap();
        let ubuntu = Some("ubuntu");

        let f = evaluate_release_support(&m, ubuntu, "20.04", today, Some(&unattached));
        assert_eq!((f.status, f.severity), (Status::Fail, Severity::High));
        let f = evaluate_release_support(&m, ubuntu, "20.04", today, None);
        assert_eq!(f.status, Status::Fail);
        let f = evaluate_release_support(&m, ubuntu, "20.04", today, Some(&attached));
        assert_eq!(f.status, Status::Pass);
        let f = evaluate_release_support(&m, ubuntu, "16.04", today, Some(&attached));
        assert_eq!(f.status, Status::Fail, "past ESM end");

        let f = evaluate_release_support(&m, ubuntu, "22.04", today, Some(&unattached));
        assert_eq!(f.status, Status::Pass, "ends 2027-05-31, outside the warning window");
        let f = evaluate_release_support(&m, ubuntu, "22.04", d(2027, 1, 15), Some(&unattached));
        assert_eq!((f.status, f.severity), (Status::Warn, Severity::Medium));
        let f = evaluate_release_support(&m, ubuntu, "22.04", today, Some(&attached));
        assert_eq!(f.status, Status::Pass);
        let f = evaluate_release_support(&m, ubuntu, "24.04", today, None);
        assert_eq!(f.status, Status::Pass);
        let f = evaluate_release_support(&m, ubuntu, "25.04", today, None);
        assert_eq!(f.status, Status::Fail, "interim past EOL");

        assert_eq!(evaluate_release_support(&m, Some("debian"), "12", today, None).status, Status::NotApplicable);
        assert_eq!(evaluate_release_support(&m, ubuntu, "", today, None).status, Status::Error);
    }

    #[test]
    fn pro_and_livepatch_decisions() {
        let m = meta(Severity::Low);
        let unattached = parse_pro_status(UNATTACHED).unwrap();
        let attached = parse_pro_status(ATTACHED).unwrap();
        assert_eq!(evaluate_ubuntu_pro(&m, Some("ubuntu"), Some(&unattached)).status, Status::Warn);
        assert_eq!(evaluate_ubuntu_pro(&m, Some("ubuntu"), Some(&attached)).status, Status::Pass);
        assert_eq!(evaluate_ubuntu_pro(&m, Some("ubuntu"), None).status, Status::NotApplicable);
        let partial = ProStatus { attached: true, services: vec![("esm-infra".into(), "enabled".into())] };
        let f = evaluate_ubuntu_pro(&m, Some("ubuntu"), Some(&partial));
        assert_eq!(f.status, Status::Warn);
        assert!(f.summary.contains("esm-apps"));

        let m = meta(Severity::Info);
        assert_eq!(evaluate_livepatch(&m, Some(&attached)).summary, "Livepatch is enabled");
        assert_eq!(evaluate_livepatch(&m, Some(&unattached)).status, Status::Pass);
        assert_eq!(evaluate_livepatch(&m, None).status, Status::NotApplicable);
    }
}
