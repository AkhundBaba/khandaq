//! `hw.driver.blocklist`: Microsoft's vulnerable driver blocklist stops
//! known-exploitable signed drivers (bring-your-own-vulnerable-driver attacks)
//! from loading.

use khandaq_core::{CheckMeta, Finding, Severity};

use crate::{HwCheck, SIX_HOURS, WithSeverity, sys};

const CI_CONFIG_KEY: &str = r"SYSTEM\CurrentControlSet\Control\CI\Config";
/// Windows 11 2022 Update, from which the blocklist is on by default.
const DEFAULT_ON_BUILD: u32 = 22621;
const BLOCKLIST_REF: &str = "https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/microsoft-recommended-driver-block-rules";

pub fn check() -> HwCheck {
    HwCheck::new(
        "hw.driver.blocklist",
        "Vulnerable driver blocklist enabled",
        Severity::Medium,
        "Blocks signed but vulnerable kernel drivers that attackers load to disable security tools.",
        false,
        SIX_HOURS,
        |m| {
            let value = sys::reg_u32(CI_CONFIG_KEY, "VulnerableDriverBlocklistEnable")?;
            Ok(vec![assess(m, value, sys::os_build()?)])
        },
    )
}

fn assess(m: &CheckMeta, value: Option<u32>, build: Option<u32>) -> Finding {
    let remediation = "Turn on 'Microsoft Vulnerable Driver Blocklist' under Windows Security > Device security > \
                       Core isolation, then reboot.";
    let finding = match value {
        Some(0) => m.fail("The vulnerable driver blocklist is turned off").key("sum.hw.driver.blocklist.off", &[]).remediation(remediation),
        Some(_) => m.pass("The vulnerable driver blocklist is enabled").key("sum.hw.driver.blocklist.on", &[]),
        None if build.is_some_and(|b| b >= DEFAULT_ON_BUILD) => {
            m.pass("The vulnerable driver blocklist is enabled (Windows default)").key("sum.hw.driver.blocklist.default_on", &[])
        }
        None => m
            .warn("The vulnerable driver blocklist is not configured on this Windows version")
            .key("sum.hw.driver.blocklist.not_configured", &[])
            .with_severity(Severity::Low)
            .remediation(remediation),
    };
    finding
        .evidence("VulnerableDriverBlocklistEnable", value.map_or("missing".into(), |v| v.to_string()))
        .evidence("os_build", build.map_or("unknown".into(), |b| b.to_string()))
        .reference(BLOCKLIST_REF)
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_core::Status;

    #[test]
    fn states() {
        let m = check().meta;
        assert_eq!(assess(&m, Some(1), Some(26100)).status, Status::Pass);
        assert_eq!(assess(&m, Some(0), Some(26100)).status, Status::Fail);
        assert_eq!(assess(&m, None, Some(26100)).status, Status::Pass);
        let f = assess(&m, None, Some(19045));
        assert_eq!((f.status, f.severity), (Status::Warn, Severity::Low));
        assert_eq!(assess(&m, None, None).status, Status::Warn);
    }
}
