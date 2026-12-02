//! `hw.cpu.speculation` on Linux: the kernel's own verdict on every CPU
//! hardware vulnerability it knows, from
//! `/sys/devices/system/cpu/vulnerabilities/*`.
//!
//! Each file holds one line: `Not affected`, `Mitigation: ...`,
//! `Vulnerable...` or `Unknown: ...`. One finding per file, all under this
//! check id with a `vulnerability` evidence key, like the Windows check.

use khandaq_core::{CheckError, CheckMeta, Finding, Severity};

use super::{LinuxCheck, UnderWsl, sys};
use crate::{SIX_HOURS, WithSeverity};

const VULN_DIR: &str = "/sys/devices/system/cpu/vulnerabilities";
const KERNEL_REF: &str = "https://docs.kernel.org/admin-guide/hw-vuln/index.html";
const UBUNTU_REF: &str = "https://ubuntu.com/security/cves";

pub fn check() -> LinuxCheck {
    LinuxCheck::new(
        "hw.cpu.speculation",
        "CPU speculative execution mitigations",
        Severity::High,
        "Spectre, Meltdown, L1TF, MDS, Retbleed and similar CPU flaws let code read memory it should not; the kernel mitigates them with microcode and kernel changes.",
        false,
        SIX_HOURS,
        // The WSL kernel reports its own (virtualised) view, which still matters.
        UnderWsl::Run,
        |m| {
            let entries: Vec<(String, String)> = sys::dir_names(VULN_DIR)
                .into_iter()
                .filter_map(|name| sys::read_trimmed(&format!("{VULN_DIR}/{name}")).map(|v| (name, v)))
                .collect();
            if entries.is_empty() {
                return Err(CheckError::Other(format!("{VULN_DIR} is missing or unreadable")));
            }
            Ok(assess(m, &entries))
        },
    )
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum State {
    NotAffected,
    Mitigated,
    Vulnerable,
    Unknown,
}

fn classify(value: &str) -> State {
    // itlb_multihit reports the KVM side, e.g. `KVM: Mitigation: VMX disabled`.
    let v = value.trim();
    let v = v.strip_prefix("KVM:").map_or(v, str::trim_start);
    if v.eq_ignore_ascii_case("Not affected") {
        State::NotAffected
    } else if v.starts_with("Mitigation") {
        State::Mitigated
    } else if v.starts_with("Vulnerable") || v.starts_with("Processor vulnerable") {
        State::Vulnerable
    } else {
        State::Unknown
    }
}

/// How bad an unmitigated vulnerability is on a typical endpoint: High for
/// flaws that leak kernel or cross-process memory from unprivileged code,
/// Low for the ones that only matter when hosting VMs, Medium otherwise.
fn severity_for(name: &str) -> Severity {
    match name {
        "meltdown"
        | "spectre_v2"
        | "l1tf"
        | "mds"
        | "retbleed"
        | "spec_rstack_overflow"
        | "gather_data_sampling"
        | "reg_file_data_sampling"
        | "indirect_target_selection"
        | "tsa" => Severity::High,
        "itlb_multihit" | "vmscape" => Severity::Low,
        _ => Severity::Medium,
    }
}

/// Human name for the files the kernel exposes; unknown ones pass through.
fn label(name: &str) -> &str {
    match name {
        "meltdown" => "Meltdown",
        "spectre_v1" => "Spectre variant 1",
        "spectre_v2" => "Spectre variant 2",
        "spec_store_bypass" => "Speculative Store Bypass",
        "l1tf" => "L1 Terminal Fault",
        "mds" => "Microarchitectural Data Sampling",
        "tsx_async_abort" => "TSX Asynchronous Abort",
        "itlb_multihit" => "iTLB multihit",
        "srbds" => "Special Register Buffer Data Sampling",
        "mmio_stale_data" => "MMIO Stale Data",
        "retbleed" => "Retbleed",
        "spec_rstack_overflow" => "Speculative Return Stack Overflow (Inception)",
        "gather_data_sampling" => "Gather Data Sampling (Downfall)",
        "reg_file_data_sampling" => "Register File Data Sampling",
        "indirect_target_selection" => "Indirect Target Selection",
        "tsa" => "Transient Scheduler Attacks",
        "old_microcode" => "Outdated CPU microcode",
        other => other,
    }
}

fn assess(m: &CheckMeta, entries: &[(String, String)]) -> Vec<Finding> {
    entries
        .iter()
        .map(|(name, value)| {
            let what = label(name);
            let f = match classify(value) {
                State::NotAffected => m
                    .pass(format!("{what}: this CPU is not affected"))
                    .key("sum.hw.cpu.speculation.not_affected", &[("what", what)])
                    .with_severity(Severity::Info),
                State::Mitigated => m.pass(format!("{what}: mitigated")).key("sum.hw.cpu.speculation.mitigated", &[("what", what)]),
                State::Vulnerable => m
                    .fail(format!("{what}: vulnerable"))
                    .key("sum.hw.cpu.speculation.vulnerable", &[("what", what)])
                    .with_severity(severity_for(name))
                    .remediation(
                        "Install the latest Ubuntu kernel and the intel-microcode or amd64-microcode package, \
                         update the UEFI/BIOS, and remove mitigations=off or similar options from the kernel \
                         command line (/etc/default/grub), then reboot.",
                    ),
                State::Unknown => m
                    .warn(format!("{what}: the kernel cannot tell whether it is mitigated"))
                    .key("sum.hw.cpu.speculation.kernel_unknown", &[("what", what)])
                    .with_severity(Severity::Low)
                    .remediation("Update the kernel and CPU microcode so the kernel can report this vulnerability."),
            };
            f.evidence("vulnerability", name).evidence("kernel_status", value).reference(KERNEL_REF).reference(UBUNTU_REF)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_core::Status;

    /// `grep . /sys/devices/system/cpu/vulnerabilities/*` style fixture.
    fn fixture(text: &str) -> Vec<(String, String)> {
        text.lines()
            .filter_map(|l| l.split_once(':'))
            .map(|(path, value)| (path.rsplit('/').next().unwrap().to_string(), value.to_string()))
            .collect()
    }

    #[test]
    fn classifies_kernel_strings() {
        assert_eq!(classify("Not affected"), State::NotAffected);
        assert_eq!(classify("Mitigation: PTI"), State::Mitigated);
        assert_eq!(classify("Mitigation: Clear CPU buffers; SMT vulnerable"), State::Mitigated);
        assert_eq!(classify("Vulnerable"), State::Vulnerable);
        assert_eq!(classify("Vulnerable: Clear CPU buffers attempted, no microcode; SMT vulnerable"), State::Vulnerable);
        assert_eq!(classify("Unknown: Dependent on hypervisor status"), State::Unknown);
        assert_eq!(classify("KVM: Mitigation: VMX disabled"), State::Mitigated);
        assert_eq!(classify("KVM: Vulnerable"), State::Vulnerable);
        assert_eq!(classify("Processor vulnerable"), State::Vulnerable);
    }

    #[test]
    fn one_finding_per_entry() {
        let entries = fixture(include_str!("fixtures/cpu_vulnerabilities.txt"));
        let findings = assess(&check().meta, &entries);
        assert_eq!(findings.len(), entries.len());

        let by = |name: &str| findings.iter().find(|f| f.evidence["vulnerability"] == name).unwrap();
        assert_eq!(by("meltdown").status, Status::Pass);
        assert_eq!((by("spectre_v1").status, by("spectre_v1").severity), (Status::Pass, Severity::High));
        assert_eq!((by("l1tf").status, by("l1tf").severity), (Status::Pass, Severity::Info));
        assert_eq!((by("mds").status, by("mds").severity), (Status::Fail, Severity::High));
        assert_eq!((by("srbds").status, by("srbds").severity), (Status::Fail, Severity::Medium));
        assert_eq!((by("itlb_multihit").status, by("itlb_multihit").severity), (Status::Fail, Severity::Low));
        assert_eq!((by("tsx_async_abort").status, by("tsx_async_abort").severity), (Status::Warn, Severity::Low));
        assert!(by("mds").summary.starts_with("Microarchitectural Data Sampling"));
        assert!(by("mds").remediation.is_some());
    }
}
