//! `os.lifecycle.support` on macOS: whether the installed major version still
//! gets security fixes.
//!
//! Apple publishes no end-of-support dates. In practice it fixes security
//! issues in the newest major version and the two before it, so this check
//! needs to know the newest one: the larger of [`MAJORS`]'s last entry and any
//! newer major version Software Update has already offered this Mac.
//! Update [`MAJORS`] each autumn when Apple ships a new version.

use khandaq_core::{Check, CheckMeta, Finding, Severity};

use super::{Spec, probe};

/// Major versions in release order: 11 Big Sur ... 15 Sequoia, then 26
/// Tahoe (Apple jumped to year-based numbers) and 27 (2026).
pub const MAJORS: &[u32] = &[11, 12, 13, 14, 15, 26, 27];

/// The newest version plus this many before it still get security fixes.
const SUPPORTED_PREVIOUS: usize = 2;

pub fn checks() -> Vec<Box<dyn Check>> {
    vec![
        Spec {
            id: "os.lifecycle.support",
            title: "macOS version support",
            severity: Severity::High,
            description: "macOS versions Apple no longer updates keep their known security holes.",
            requires_admin: false,
            interval_mins: 24 * 60,
        }
        .build(probe!(live::support)),
    ]
}

/// Majors that still get security fixes: the newest known (from the table or
/// an offered upgrade) and the two before it.
pub fn supported_majors(offered: &[u32]) -> Vec<u32> {
    let mut known: Vec<u32> = MAJORS.to_vec();
    for m in offered {
        if !known.contains(m) {
            known.push(*m);
        }
    }
    known.sort_unstable();
    known.iter().rev().take(SUPPORTED_PREVIOUS + 1).copied().collect()
}

pub fn evaluate(meta: &CheckMeta, installed: &str, offered: &[u32]) -> Finding {
    let Some(major) = super::updates::major(installed) else {
        return meta
            .error("Could not read the installed macOS version")
            .key("sum.os.lifecycle.support.mac_unknown_version", &[])
            .evidence("version", installed);
    };
    let supported = supported_majors(offered);
    let newest = supported[0];
    let list = supported.iter().map(u32::to_string).collect::<Vec<_>>().join(", ");
    let finding = if major > newest {
        meta.pass(format!("macOS {installed} is newer than the versions this check knows"))
            .key("sum.os.lifecycle.support.mac_newer", &[("version", installed)])
    } else if supported.contains(&major) {
        meta.pass(format!("macOS {major} still gets security updates"))
            .key("sum.os.lifecycle.support.mac_ok", &[("major", &major.to_string())])
    } else {
        meta.fail(format!("macOS {major} no longer gets security updates")).key("sum.os.lifecycle.support.mac_ended", &[("major", &major.to_string())]).remediation(
            "Upgrade macOS in System Settings > General > Software Update. If this Mac cannot run a supported version, plan to replace it.",
        )
    };
    finding
        .evidence("installed", installed)
        .evidence("supported_majors", list)
        .evidence("basis", "Apple fixes security issues in the newest macOS and the two before it; it publishes no end dates")
}

#[cfg(target_os = "macos")]
mod live {
    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};

    use super::evaluate;
    use crate::macos::plist_value;
    use crate::macos::updates::{PREFS, major, parse_recommended};

    pub fn support(meta: &CheckMeta, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        // Newer majors Software Update has offered keep the table honest between releases.
        let offered: Vec<u32> = plist_value(PREFS, "RecommendedUpdates", "json")
            .ok()
            .flatten()
            .and_then(|json| parse_recommended(&json))
            .unwrap_or_default()
            .iter()
            .filter_map(|u| major(&u.version))
            .collect();
        Ok(vec![evaluate(meta, &ctx.platform.version, &offered)])
    }
}

#[cfg(test)]
mod tests {
    use khandaq_core::Status;

    use super::*;
    use crate::macos::tests::meta;

    #[test]
    fn support_window() {
        assert_eq!(supported_majors(&[]), vec![27, 26, 15]);
        assert_eq!(supported_majors(&[28, 27]), vec![28, 27, 26], "an offered 28 moves the window");

        let m = meta(Severity::High);
        assert_eq!(evaluate(&m, "26.6.2", &[27]).status, Status::Pass);
        assert_eq!(evaluate(&m, "15.7.1", &[]).status, Status::Pass);
        assert_eq!(evaluate(&m, "14.8", &[]).status, Status::Fail);
        assert_eq!(evaluate(&m, "15.7.1", &[28]).status, Status::Fail);
        assert_eq!(evaluate(&m, "30.0", &[]).status, Status::Pass);
        assert_eq!(evaluate(&m, "", &[]).status, Status::Error);
    }
}
