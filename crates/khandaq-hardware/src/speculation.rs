//! `hw.cpu.speculation`: Windows mitigations for CPU speculative-execution
//! vulnerabilities, read with `NtQuerySystemInformation`.
//!
//! Flag layout and decision rules follow Microsoft's MIT-licensed
//! SpeculationControl module (`Get-SpeculationControlSettings`). Emits one
//! finding per vulnerability, all under this check id with a `cve` evidence key.
//! When Windows does not report a flag, the finding says so instead of guessing.

use khandaq_core::{CheckMeta, Finding, Severity};

use crate::sys::{self, NtQuery};
use crate::{HwCheck, SIX_HOURS, WithSeverity};

const SYSTEM_KERNEL_VA_SHADOW_INFORMATION: i32 = 196;
const SYSTEM_SPECULATION_CONTROL_INFORMATION: i32 = 201;

const GUIDANCE_REF: &str = "https://support.microsoft.com/help/4073119";
const MODULE_REF: &str = "https://github.com/microsoft/SpeculationControl";

/// `SYSTEM_SPECULATION_CONTROL_INFORMATION` flag bits.
mod scf {
    pub const BPB_ENABLED: u32 = 0x01;
    pub const BPB_DISABLED_SYSTEM_POLICY: u32 = 0x02;
    pub const BPB_DISABLED_NO_HARDWARE_SUPPORT: u32 = 0x04;
    pub const SSBD_AVAILABLE: u32 = 0x100;
    pub const SSBD_SUPPORTED: u32 = 0x200;
    pub const SSBD_SYSTEM_WIDE: u32 = 0x400;
    pub const SSBD_REQUIRED: u32 = 0x1000;
    pub const RETPOLINE_ENABLED: u32 = 0x4000;
    pub const ENHANCED_IBRS: u32 = 0x10000;
    pub const ENHANCED_IBRS_REPORTED: u32 = 0x80_0000;
    pub const MDS_HARDWARE_PROTECTED: u32 = 0x100_0000;
    pub const MB_CLEAR_ENABLED: u32 = 0x200_0000;
    pub const MB_CLEAR_REPORTED: u32 = 0x400_0000;
}

/// `SYSTEM_KERNEL_VA_SHADOW_INFORMATION` flag bits.
mod kva {
    pub const ENABLED: u32 = 0x01;
    pub const PCID: u32 = 0x04;
    pub const REQUIRED: u32 = 0x10;
    pub const REQUIRED_AVAILABLE: u32 = 0x20;
    pub const L1TF_FLUSH_SUPPORTED: u32 = 0x1000;
    pub const L1TF_MITIGATION_PRESENT: u32 = 0x2000;
}

pub fn check() -> HwCheck {
    HwCheck::new(
        "hw.cpu.speculation",
        "CPU speculative execution mitigations",
        Severity::High,
        "Spectre, Meltdown, L1TF and MDS let code read memory it should not; Windows mitigates them with microcode and kernel changes.",
        false,
        SIX_HOURS,
        |m| {
            let spec = sys::nt_query_flags(SYSTEM_SPECULATION_CONTROL_INFORMATION);
            let kva = sys::nt_query_flags(SYSTEM_KERNEL_VA_SHADOW_INFORMATION);
            Ok(assess(m, spec, kva))
        },
    )
}

/// Turns raw query results into one finding per vulnerability.
fn assess(m: &CheckMeta, spec: NtQuery, kva: NtQuery) -> Vec<Finding> {
    let spec_flags = flags(spec);
    let kva_flags = flags(kva);
    let tag = |f: Finding, cve: &str, name: &str| {
        let f = f.evidence("cve", cve).evidence("vulnerability", name).reference(cve).reference(GUIDANCE_REF);
        let f = with_raw(f, "speculation_flags", spec);
        with_raw(f, "kva_shadow_flags", kva).reference(MODULE_REF)
    };

    vec![
        tag(bti(m, spec_flags), "CVE-2017-5715", "Branch Target Injection (Spectre v2)"),
        tag(meltdown(m, kva_flags), "CVE-2017-5754", "Rogue Data Cache Load (Meltdown)"),
        tag(l1tf(m, kva_flags), "CVE-2018-3620", "L1 Terminal Fault"),
        tag(mds(m, spec_flags), "CVE-2018-12130", "Microarchitectural Data Sampling"),
        tag(ssb(m, spec_flags), "CVE-2018-3639", "Speculative Store Bypass"),
    ]
}

fn flags(q: NtQuery) -> Option<u32> {
    match q {
        NtQuery::Ok(f, _) => Some(f),
        _ => None,
    }
}

fn with_raw(f: Finding, key: &str, q: NtQuery) -> Finding {
    match q {
        NtQuery::Ok(first, Some(second)) => f.evidence(key, format!("{first:#010x} {second:#010x}")),
        NtQuery::Ok(first, None) => f.evidence(key, format!("{first:#010x}")),
        NtQuery::Unsupported => f.evidence(key, "not reported by this Windows version"),
        NtQuery::Failed(status) => f.evidence(key, format!("query failed, NTSTATUS {status:#010x}")),
    }
}

fn unknown(m: &CheckMeta, what: &str) -> Finding {
    m.error(format!("{what}: Windows does not report the mitigation state"))
        .key("sum.hw.cpu.speculation.unknown", &[("what", what)])
        .evidence("state", "unknown")
}

const UPDATE_FIRMWARE: &str =
    "Install the latest UEFI/BIOS (CPU microcode) from the device maker and the latest Windows cumulative update.";
const POLICY_OVERRIDE: &str = "Remove the FeatureSettingsOverride / FeatureSettingsOverrideMask values under \
     HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management unless they were set on purpose, then reboot.";

fn bti(m: &CheckMeta, flags: Option<u32>) -> Finding {
    let Some(f) = flags else {
        return unknown(m, "Spectre v2");
    };
    let has = |bit| f & bit != 0;
    let detail = |x: Finding| {
        x.evidence("retpoline", has(scf::RETPOLINE_ENABLED)).evidence(
            "enhanced_ibrs",
            if has(scf::ENHANCED_IBRS_REPORTED) { has(scf::ENHANCED_IBRS).to_string() } else { "unknown".into() },
        )
    };
    let finding = if has(scf::BPB_ENABLED) {
        m.pass("Spectre v2 mitigation is enabled").key("sum.hw.cpu.speculation.spectre_v2_on", &[])
    } else if has(scf::BPB_DISABLED_SYSTEM_POLICY) {
        m.fail("Spectre v2 mitigation is disabled by system policy")
            .key("sum.hw.cpu.speculation.spectre_v2_policy", &[])
            .remediation(POLICY_OVERRIDE)
    } else if has(scf::BPB_DISABLED_NO_HARDWARE_SUPPORT) {
        m.fail("Spectre v2 mitigation is off because the CPU microcode lacks support")
            .key("sum.hw.cpu.speculation.spectre_v2_no_microcode", &[])
            .remediation(UPDATE_FIRMWARE)
    } else {
        m.fail("Spectre v2 mitigation is not enabled").key("sum.hw.cpu.speculation.spectre_v2_off", &[]).remediation(UPDATE_FIRMWARE)
    };
    detail(finding)
}

/// Whether the CPU needs kernel VA shadowing; `None` when Windows does not say.
fn kva_required(f: u32) -> Option<bool> {
    (f & kva::REQUIRED_AVAILABLE != 0).then_some(f & kva::REQUIRED != 0)
}

fn meltdown(m: &CheckMeta, flags: Option<u32>) -> Finding {
    let Some(f) = flags else {
        return unknown(m, "Meltdown");
    };
    let enabled = f & kva::ENABLED != 0;
    let finding = match (kva_required(f), enabled) {
        (Some(false), _) => m.pass("CPU is not affected by Meltdown").key("sum.hw.cpu.speculation.meltdown_not_affected", &[]),
        (_, true) => m.pass("Meltdown mitigation (kernel VA shadowing) is enabled").key("sum.hw.cpu.speculation.meltdown_on", &[]),
        (Some(true), false) => m
            .fail("Meltdown mitigation (kernel VA shadowing) is not enabled")
            .key("sum.hw.cpu.speculation.meltdown_off", &[])
            .remediation(POLICY_OVERRIDE),
        (None, false) => unknown(m, "Meltdown"),
    };
    finding.evidence("kva_shadow_enabled", enabled).evidence("pcid", f & kva::PCID != 0)
}

fn l1tf(m: &CheckMeta, flags: Option<u32>) -> Finding {
    let Some(f) = flags else {
        return unknown(m, "L1 Terminal Fault");
    };
    let present = f & kva::L1TF_MITIGATION_PRESENT != 0;
    let enabled = present && f & kva::ENABLED != 0;
    let finding = match (kva_required(f), enabled) {
        (Some(false), _) => m.pass("CPU is not affected by L1 Terminal Fault").key("sum.hw.cpu.speculation.l1tf_not_affected", &[]),
        (_, true) => m.pass("L1 Terminal Fault mitigation is enabled").key("sum.hw.cpu.speculation.l1tf_on", &[]),
        (Some(true), false) => m
            .fail("L1 Terminal Fault mitigation is not enabled")
            .key("sum.hw.cpu.speculation.l1tf_off", &[])
            .remediation(format!("{UPDATE_FIRMWARE} {POLICY_OVERRIDE}")),
        (None, false) => unknown(m, "L1 Terminal Fault"),
    };
    finding
        .with_severity(Severity::Medium)
        .evidence("l1tf_mitigation_present", present)
        .evidence("l1tf_flush_supported", f & kva::L1TF_FLUSH_SUPPORTED != 0)
}

fn mds(m: &CheckMeta, flags: Option<u32>) -> Finding {
    let Some(f) = flags else {
        return unknown(m, "MDS");
    };
    let finding = if f & scf::MB_CLEAR_REPORTED == 0 {
        unknown(m, "MDS")
    } else if f & scf::MDS_HARDWARE_PROTECTED != 0 {
        m.pass("CPU is not affected by MDS").key("sum.hw.cpu.speculation.mds_not_affected", &[])
    } else if f & scf::MB_CLEAR_ENABLED != 0 {
        m.pass("MDS mitigation (buffer clearing) is enabled").key("sum.hw.cpu.speculation.mds_on", &[])
    } else {
        m.fail("MDS mitigation is not enabled")
            .key("sum.hw.cpu.speculation.mds_off", &[])
            .remediation(format!("{UPDATE_FIRMWARE} {POLICY_OVERRIDE}"))
    };
    finding.with_severity(Severity::Medium)
}

/// Windows leaves SSBD off by default for performance, so a missing
/// system-wide mitigation is informational only.
fn ssb(m: &CheckMeta, flags: Option<u32>) -> Finding {
    let Some(f) = flags else {
        return unknown(m, "Speculative Store Bypass");
    };
    let has = |bit| f & bit != 0;
    let finding = if !has(scf::SSBD_AVAILABLE) {
        unknown(m, "Speculative Store Bypass")
    } else if !has(scf::SSBD_REQUIRED) {
        m.pass("CPU is not affected by Speculative Store Bypass").key("sum.hw.cpu.speculation.ssb_not_affected", &[])
    } else if has(scf::SSBD_SYSTEM_WIDE) {
        m.pass("Speculative Store Bypass mitigation is enabled system-wide").key("sum.hw.cpu.speculation.ssb_on", &[])
    } else {
        // The Windows default, not a problem (launch audit S10: it was a Warn note with
        // an unrelated Get-HotFix command). Enable it only where Microsoft guidance
        // applies to the machine's workloads, since it costs performance.
        m.pass("Speculative Store Bypass mitigation is not enabled system-wide (Windows default)")
            .key("sum.hw.cpu.speculation.ssb_off", &[])
            .evidence("windows_default", "true")
    };
    finding.with_severity(Severity::Info).evidence("ssbd_hardware_support", has(scf::SSBD_SUPPORTED))
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_core::Status;

    fn statuses(spec: NtQuery, kva: NtQuery) -> Vec<(String, Status)> {
        assess(&check().meta, spec, kva).into_iter().map(|f| (f.evidence["cve"].clone(), f.status)).collect()
    }

    fn by_cve(spec: NtQuery, kva: NtQuery, cve: &str) -> Status {
        statuses(spec, kva).into_iter().find(|(c, _)| c == cve).unwrap().1
    }

    // Modern Intel laptop: eIBRS, not Meltdown-affected, MDS hardware-protected, SSBD required but off.
    const MODERN_SPEC: u32 = scf::BPB_ENABLED
        | scf::ENHANCED_IBRS
        | scf::ENHANCED_IBRS_REPORTED
        | scf::MB_CLEAR_REPORTED
        | scf::MDS_HARDWARE_PROTECTED
        | scf::SSBD_AVAILABLE
        | scf::SSBD_SUPPORTED
        | scf::SSBD_REQUIRED;
    const MODERN_KVA: u32 = kva::REQUIRED_AVAILABLE | kva::L1TF_FLUSH_SUPPORTED;

    #[test]
    fn modern_cpu_passes() {
        let s = statuses(NtQuery::Ok(MODERN_SPEC, Some(0)), NtQuery::Ok(MODERN_KVA, None));
        assert_eq!(s.len(), 5);
        // SSBD off system-wide (CVE-2018-3639) is the Windows default and passes too.
        for (cve, status) in &s {
            assert_eq!(*status, Status::Pass, "{cve}");
        }
    }

    #[test]
    fn affected_cpu_without_mitigations_fails() {
        let spec = scf::BPB_DISABLED_NO_HARDWARE_SUPPORT | scf::MB_CLEAR_REPORTED;
        let kva_flags = kva::REQUIRED_AVAILABLE | kva::REQUIRED;
        let s = statuses(NtQuery::Ok(spec, None), NtQuery::Ok(kva_flags, None));
        assert!(s[..4].iter().all(|(_, st)| *st == Status::Fail), "{s:?}");
    }

    #[test]
    fn mitigated_old_cpu_passes() {
        let spec = scf::BPB_ENABLED | scf::MB_CLEAR_REPORTED | scf::MB_CLEAR_ENABLED;
        let kva_flags = kva::REQUIRED_AVAILABLE | kva::REQUIRED | kva::ENABLED | kva::L1TF_MITIGATION_PRESENT;
        let spec = NtQuery::Ok(spec, None);
        let kva_q = NtQuery::Ok(kva_flags, None);
        for cve in ["CVE-2017-5715", "CVE-2017-5754", "CVE-2018-3620", "CVE-2018-12130"] {
            assert_eq!(by_cve(spec, kva_q, cve), Status::Pass, "{cve}");
        }
    }

    #[test]
    fn policy_disabled_bti() {
        let f = bti(&check().meta, Some(scf::BPB_DISABLED_SYSTEM_POLICY));
        assert_eq!(f.status, Status::Fail);
        assert!(f.summary.contains("policy"));
    }

    #[test]
    fn unknown_flags_are_reported_as_unknown() {
        // Older builds without the "reported" bits.
        let s = statuses(NtQuery::Ok(0, None), NtQuery::Ok(0, None));
        for cve in ["CVE-2017-5754", "CVE-2018-3620", "CVE-2018-12130", "CVE-2018-3639"] {
            assert_eq!(s.iter().find(|(c, _)| c == cve).unwrap().1, Status::Error, "{cve}");
        }
        let s = statuses(NtQuery::Unsupported, NtQuery::Failed(-1));
        assert!(s.iter().all(|(_, st)| *st == Status::Error));
        let f = &assess(&check().meta, NtQuery::Unsupported, NtQuery::Unsupported)[0];
        assert_eq!(f.evidence["state"], "unknown");
        assert_eq!(f.evidence["speculation_flags"], "not reported by this Windows version");
    }

    #[test]
    fn kva_enabled_without_required_info_passes() {
        assert_eq!(meltdown(&check().meta, Some(kva::ENABLED)).status, Status::Pass);
    }

    #[test]
    fn severities() {
        let fs = assess(&check().meta, NtQuery::Ok(MODERN_SPEC, None), NtQuery::Ok(MODERN_KVA, None));
        let sev: Vec<_> = fs.iter().map(|f| f.severity).collect();
        assert_eq!(sev, [Severity::High, Severity::High, Severity::Medium, Severity::Medium, Severity::Info]);
        // Launch audit S10: SSBD off is the Windows default: a pass, not a note to act on.
        let ssb = ssb(&check().meta, Some(scf::SSBD_AVAILABLE | scf::SSBD_REQUIRED));
        assert_eq!((ssb.status, ssb.remediation.as_deref()), (Status::Pass, None));
    }
}
