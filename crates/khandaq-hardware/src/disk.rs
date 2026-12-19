//! `hw.disk.health` and `hw.disk.trim`: drive wear and errors from the
//! drive's own counters, and whether the system sends TRIM to SSDs.
//!
//! Where the numbers come from:
//! - Windows: `MSFT_PhysicalDisk` (name, media and bus type, and Windows'
//!   own health verdict, readable without administrator rights), the NVMe
//!   health log page through `IOCTL_STORAGE_QUERY_PROPERTY` (a query handle
//!   is enough on current Windows) and, as administrator (the service), the
//!   ATA SMART attribute table through `SMART_RCV_DRIVE_DATA`. TRIM: the NTFS and ReFS values
//!   (`DisableDeleteNotification`, `RefsDisableDeleteNotification`) that
//!   `fsutil behavior query DisableDeleteNotify` reads; Dev Drives are ReFS.
//! - Ubuntu/Linux: the NVMe health log through the kernel's NVMe admin ioctl
//!   on `/dev/nvmeN` (root). SATA SMART needs ATA pass-through, which is not
//!   read here: those drives are reported as not checked, with `smartctl` as
//!   the way to look. TRIM: SSDs from sysfs, then `fstrim.timer` or a
//!   `discard` mount.
//! - macOS: `diskutil info` gives only the SMART verdict (Verified or
//!   Failing); macOS exposes no wear counters. TRIM: `system_profiler`.
//!
//! Limits are data (`data/disk.json`). Nothing here writes to a drive: the
//! only fixes, turning TRIM back on, are the catalogue settings `win.trim`
//! (NTFS) and `win.trim_refs` (ReFS).

// Each platform's probe uses only its own parsers and states; tests use all of them.
#![cfg_attr(not(test), allow(dead_code))]

use std::sync::OnceLock;
use std::time::Duration;

use khandaq_core::{Check, CheckContext, CheckError, CheckMeta, Domain, Finding, Severity, Targets};
use serde::Deserialize;

use crate::{DAILY, WithSeverity};

pub const HEALTH_ID: &str = "hw.disk.health";
pub const TRIM_ID: &str = "hw.disk.trim";

#[derive(Debug, Clone, Deserialize)]
pub struct Limits {
    pub nvme: NvmeLimits,
    pub ata: AtaLimits,
}

#[derive(Debug, Clone, Deserialize)]
pub struct NvmeLimits {
    pub used_warn: u8,
    pub used_fail: u8,
    pub media_errors_warn: u64,
    pub temp_warn_c: i32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AtaLimits {
    pub reallocated_warn: u64,
    pub reallocated_fail: u64,
    pub pending_fail: u64,
    pub uncorrectable_fail: u64,
    pub temp_warn_c: i32,
}

#[derive(Deserialize)]
struct DataFile {
    schema: u32,
    nvme: NvmeLimits,
    ata: AtaLimits,
}

pub fn limits() -> &'static Limits {
    static L: OnceLock<Limits> = OnceLock::new();
    L.get_or_init(|| {
        let d: DataFile = serde_json::from_str(include_str!("../data/disk.json")).expect("data/disk.json parses (tested)");
        assert_eq!(d.schema, 1, "data/disk.json schema");
        Limits { nvme: d.nvme, ata: d.ata }
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bus {
    Nvme,
    Ata,
    Other,
}

/// The operating system's own verdict on a drive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OsVerdict {
    Healthy,
    Warning,
    Unhealthy,
}

/// NVMe SMART / Health Information log page (02h), the fields judged here.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NvmeHealth {
    pub critical_warning: u8,
    pub temp_c: i32,
    pub spare: u8,
    pub spare_threshold: u8,
    pub used: u8,
    pub media_errors: u64,
    pub power_on_hours: u64,
}

/// Parses the 512-byte log page. Little-endian; 128-bit counters saturate at `u64::MAX`.
pub fn parse_nvme_log(b: &[u8]) -> Option<NvmeHealth> {
    if b.len() < 192 {
        return None;
    }
    let u128_at = |o: usize| {
        let lo = u64::from_le_bytes(b[o..o + 8].try_into().unwrap_or_default());
        let hi = u64::from_le_bytes(b[o + 8..o + 16].try_into().unwrap_or_default());
        if hi == 0 { lo } else { u64::MAX }
    };
    let kelvin = u16::from_le_bytes([b[1], b[2]]) as i32;
    Some(NvmeHealth {
        critical_warning: b[0],
        temp_c: if kelvin == 0 { 0 } else { kelvin - 273 },
        spare: b[3],
        spare_threshold: b[4],
        used: b[5],
        power_on_hours: u128_at(128),
        media_errors: u128_at(160),
    })
}

/// ATA SMART attributes judged here; `None` when the drive does not report one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AtaSmart {
    pub reallocated: Option<u64>,
    pub pending: Option<u64>,
    pub uncorrectable: Option<u64>,
    pub power_on_hours: Option<u64>,
    pub temp_c: Option<i32>,
}

/// Parses the 512-byte SMART READ DATA table: 30 entries of 12 bytes from
/// offset 2 (id, flags, current, worst, 6 raw bytes, reserved). Raw values
/// are read as their low 32 bits (some makers pack minutes or extremes into
/// the high bytes); the temperature is the low byte.
pub fn parse_ata_smart(b: &[u8]) -> Option<AtaSmart> {
    if b.len() < 362 {
        return None;
    }
    let mut s = AtaSmart::default();
    for e in b[2..362].as_chunks::<12>().0 {
        let raw = u32::from_le_bytes([e[5], e[6], e[7], e[8]]) as u64;
        match e[0] {
            5 => s.reallocated = Some(raw),
            9 => s.power_on_hours = Some(raw),
            194 => s.temp_c = Some(e[5] as i32),
            197 => s.pending = Some(raw),
            198 => s.uncorrectable = Some(raw),
            _ => {}
        }
    }
    Some(s)
}

/// One physical drive and whatever could be read about it.
#[derive(Debug, Clone, PartialEq)]
pub struct Disk {
    pub name: String,
    pub bus: Bus,
    pub os: Option<OsVerdict>,
    pub nvme: Option<NvmeHealth>,
    pub ata: Option<AtaSmart>,
    /// The platform's own wording for an unread drive: `admin` (Windows, counters need administrator rights),
    /// `sata_linux` (not read on Linux), `mac` (macOS gives only the SMART verdict).
    pub note: &'static str,
}

/// Why a drive is reported: a stable code and whether it means failure.
fn reasons(d: &Disk, l: &Limits) -> Vec<(&'static str, bool)> {
    let mut out = Vec::new();
    if let Some(n) = &d.nvme {
        if n.critical_warning != 0 {
            out.push(("critical_warning", true));
        }
        if n.spare_threshold > 0 && n.spare < n.spare_threshold {
            out.push(("spare_below_threshold", true));
        }
        if n.used >= l.nvme.used_fail {
            out.push(("rated_life_used_up", true));
        } else if n.used >= l.nvme.used_warn {
            out.push(("wear", false));
        }
        if n.media_errors >= l.nvme.media_errors_warn {
            out.push(("media_errors", false));
        }
        if n.temp_c >= l.nvme.temp_warn_c {
            out.push(("hot", false));
        }
    }
    if let Some(a) = &d.ata {
        if a.pending.is_some_and(|v| v >= l.ata.pending_fail) {
            out.push(("pending_sectors", true));
        }
        if a.uncorrectable.is_some_and(|v| v >= l.ata.uncorrectable_fail) {
            out.push(("uncorrectable_sectors", true));
        }
        match a.reallocated {
            Some(v) if v >= l.ata.reallocated_fail => out.push(("many_reallocated_sectors", true)),
            Some(v) if v >= l.ata.reallocated_warn => out.push(("reallocated_sectors", false)),
            _ => {}
        }
        if a.temp_c.is_some_and(|t| t >= l.ata.temp_warn_c) {
            out.push(("hot", false));
        }
    }
    match d.os {
        Some(OsVerdict::Unhealthy) => out.push(("os_unhealthy", true)),
        Some(OsVerdict::Warning) => out.push(("os_warning", false)),
        _ => {}
    }
    out
}

fn opt(v: Option<impl ToString>) -> String {
    v.map_or_else(|| "?".into(), |v| v.to_string())
}

/// The finding for one drive.
pub fn assess(meta: &CheckMeta, d: &Disk, l: &Limits) -> Finding {
    let why = reasons(d, l);
    let failing = why.iter().any(|r| r.1);
    let (case, text_case) = match (failing, why.is_empty()) {
        (true, _) => ("failing", "is reporting failure signs"),
        (false, false) => ("watch", "shows early signs of wear or errors"),
        _ => ("ok", "looks healthy"),
    };
    let disk = d.name.as_str();
    let (key, args, english): (String, Vec<(&str, String)>, String) = if let Some(n) = &d.nvme {
        (
            format!("sum.{HEALTH_ID}.nvme_{case}"),
            vec![
                ("disk", disk.into()),
                ("used", n.used.to_string()),
                ("spare", n.spare.to_string()),
                ("errors", n.media_errors.to_string()),
                ("temp", n.temp_c.to_string()),
                ("hours", n.power_on_hours.to_string()),
            ],
            format!(
                "{disk} {text_case}: {}% of rated life used, {}% spare left, {} media errors, {} °C, {} hours powered on",
                n.used, n.spare, n.media_errors, n.temp_c, n.power_on_hours
            ),
        )
    } else if let Some(a) = &d.ata {
        (
            format!("sum.{HEALTH_ID}.ata_{case}"),
            vec![("disk", disk.into()), ("reallocated", opt(a.reallocated)), ("pending", opt(a.pending)), ("hours", opt(a.power_on_hours))],
            format!(
                "{disk} {text_case}: {} reallocated and {} pending sectors, {} hours powered on",
                opt(a.reallocated),
                opt(a.pending),
                opt(a.power_on_hours)
            ),
        )
    } else {
        // Only a verdict, or nothing: say which, and why there are no counters.
        let case = match (d.os, d.note) {
            (None, "sata_linux") => "not_read".to_string(),
            // Counters that need administrator or root rights the probe did not have.
            (None, _) => "no_access".to_string(),
            (_, "mac") => format!("mac_{case}"),
            _ => format!("os_{case}"),
        };
        (format!("sum.{HEALTH_ID}.{case}"), vec![("disk", disk.into())], format!("{disk} {text_case} (no detailed counters read)"))
    };
    let args: Vec<(&str, &str)> = args.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let finding = if failing {
        meta.fail(english).key(&key, &args).with_severity(Severity::High).remediation(
            "Back up this drive now and plan to replace it. Copy anything you cannot lose first; a drive reporting these signs can stop working without further warning.",
        )
    } else if !why.is_empty() {
        meta.warn(english)
            .key(&key, &args)
            .with_severity(Severity::Medium)
            .remediation("Keep backups of this drive current and watch it; the next check shows whether the numbers keep rising.")
    } else if key.ends_with("not_read") || key.ends_with("no_access") {
        meta.not_applicable(english).key(&key, &args)
    } else {
        meta.pass(english).key(&key, &args)
    };
    let mut f = finding.evidence("disk", disk).evidence(
        "bus",
        match d.bus {
            Bus::Nvme => "nvme",
            Bus::Ata => "ata",
            Bus::Other => "other",
        },
    );
    if let Some(n) = &d.nvme {
        f = f
            .evidence("percentage_used", n.used)
            .evidence("available_spare", n.spare)
            .evidence("spare_threshold", n.spare_threshold)
            .evidence("media_errors", n.media_errors)
            .evidence("critical_warning", format!("{:#04x}", n.critical_warning))
            .evidence("temperature_c", n.temp_c)
            .evidence("power_on_hours", n.power_on_hours);
    }
    if let Some(a) = &d.ata {
        f = f
            .evidence("reallocated_sectors", opt(a.reallocated))
            .evidence("pending_sectors", opt(a.pending))
            .evidence("uncorrectable_sectors", opt(a.uncorrectable))
            .evidence("temperature_c", opt(a.temp_c))
            .evidence("power_on_hours", opt(a.power_on_hours));
    }
    if let Some(v) = d.os {
        f = f.evidence("os_verdict", format!("{v:?}").to_lowercase());
    }
    if d.nvme.is_none() && d.ata.is_none() {
        f = f.evidence("counters", d.note);
    }
    if !why.is_empty() {
        f = f.evidence("reasons", why.iter().map(|r| r.0).collect::<Vec<_>>().join(","));
    }
    f
}

pub fn assess_all(meta: &CheckMeta, disks: &[Disk], l: &Limits) -> Vec<Finding> {
    if disks.is_empty() {
        return vec![meta.not_applicable("No physical drives found").key("sum.hw.disk.health.none", &[])];
    }
    disks.iter().map(|d| assess(meta, d, l)).collect()
}

/// What the system does about TRIM for its SSDs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trim {
    /// Windows sends TRIM on NTFS and ReFS (both values 0 or unset).
    WinOn,
    /// Windows was told not to, on NTFS, ReFS or both (the value is not 0).
    WinOff {
        ntfs: bool,
        refs: bool,
    },
    /// Linux: `fstrim.timer` is enabled.
    LinuxTimer,
    /// Linux: a file system is mounted with `discard`.
    LinuxMount,
    LinuxOff,
    /// macOS: every SSD reports TRIM support on.
    MacOn,
    /// macOS: a (third-party) SSD has TRIM off.
    MacOff,
}

pub fn assess_trim(meta: &CheckMeta, ssds: usize, trim: Trim) -> Finding {
    if ssds == 0 {
        return meta.not_applicable("No SSD found").key("sum.hw.disk.trim.no_ssd", &[]);
    }
    let f = match trim {
        Trim::WinOn => meta.pass("TRIM is on for the SSDs").key("sum.hw.disk.trim.on", &[]),
        Trim::LinuxTimer => meta.pass("fstrim.timer trims the SSDs weekly").key("sum.hw.disk.trim.linux_timer", &[]),
        Trim::LinuxMount => meta.pass("SSD file systems are mounted with discard").key("sum.hw.disk.trim.linux_mount", &[]),
        Trim::MacOn => meta.pass("TRIM is on for the SSDs").key("sum.hw.disk.trim.on", &[]),
        Trim::WinOff { ntfs, refs } => meta
            .warn("TRIM is turned off: SSDs slow down and wear faster")
            .key("sum.hw.disk.trim.off", &[])
            .remediation(
                "Turn TRIM back on (fsutil behavior set DisableDeleteNotify NTFS 0 / ReFS 0); the Fix button does it and can be undone.",
            )
            .evidence("ntfs", if ntfs { "off" } else { "on" })
            .evidence("refs", if refs { "off" } else { "on" }),
        Trim::LinuxOff => meta
            .warn("Nothing trims the SSDs: fstrim.timer is off and no file system uses discard")
            .key("sum.hw.disk.trim.linux_off", &[])
            .remediation("sudo systemctl enable --now fstrim.timer"),
        Trim::MacOff => meta
            .warn("TRIM is off for a third-party SSD")
            .key("sum.hw.disk.trim.mac_off", &[])
            .remediation("Back up first, then run sudo trimforce enable; the Mac restarts."),
    };
    let state = match trim {
        Trim::WinOff { .. } => "WinOff".to_string(),
        t => format!("{t:?}"),
    };
    f.evidence("ssds", ssds).evidence("trim", state)
}

type Probe = fn(&CheckMeta, &CheckContext) -> Result<Vec<Finding>, CheckError>;

struct DiskCheck {
    meta: CheckMeta,
    probe: Probe,
}

impl Check for DiskCheck {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    fn run(&self, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        (self.probe)(&self.meta, ctx)
    }
}

pub fn checks() -> Vec<Box<dyn Check>> {
    let make = |id, title, severity, description, requires_admin, interval: Duration, probe| {
        Box::new(DiskCheck {
            meta: CheckMeta {
                id,
                title,
                domain: Domain::Hardware,
                targets: Targets::EVERYWHERE,
                severity,
                description,
                requires_admin,
                interval,
            },
            probe,
        }) as Box<dyn Check>
    };
    vec![
        make(
            HEALTH_ID,
            "Drive health",
            Severity::High,
            "Wear, spare capacity, media errors, bad sectors and temperature as each drive reports them, so a failing drive is noticed while its data can still be copied.",
            true,
            DAILY,
            live::health,
        ),
        make(
            TRIM_ID,
            "TRIM for SSDs",
            Severity::Low,
            "Without TRIM an SSD does not learn which blocks are free, so it slows down and wears faster.",
            false,
            DAILY,
            live::trim,
        ),
    ]
}

#[cfg(windows)]
mod live {
    use super::*;
    use crate::sys;

    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct PhysicalDisk {
        device_id: Option<String>,
        friendly_name: Option<String>,
        media_type: Option<u16>,
        bus_type: Option<u16>,
        health_status: Option<u16>,
    }

    const STORAGE_NS: &str = r"ROOT\Microsoft\Windows\Storage";

    fn physical() -> Result<Vec<PhysicalDisk>, CheckError> {
        sys::wmi_query(STORAGE_NS, "SELECT DeviceId, FriendlyName, MediaType, BusType, HealthStatus FROM MSFT_PhysicalDisk")
    }

    pub fn health(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let mut disks = Vec::new();
        // BusType 14 Virtual and 15 File Backed Virtual are not drives.
        for p in physical()?.into_iter().filter(|p| !matches!(p.bus_type, Some(14 | 15))) {
            let number = p.device_id.as_deref().and_then(|d| d.trim().parse::<u32>().ok());
            let bus = match p.bus_type {
                Some(17) => Bus::Nvme,
                Some(3 | 11) => Bus::Ata,
                _ => Bus::Other,
            };
            let (nvme, ata) = match (number, bus) {
                (Some(n), Bus::Nvme) => (sys::nvme_health_log(n).as_deref().and_then(parse_nvme_log), None),
                (Some(n), Bus::Ata) => (None, sys::ata_smart_data(n).as_deref().and_then(parse_ata_smart)),
                _ => (None, None),
            };
            disks.push(Disk {
                name: p.friendly_name.unwrap_or_else(|| format!("Disk {}", number.map_or_else(|| "?".into(), |n| n.to_string()))),
                bus,
                os: match p.health_status {
                    Some(0) => Some(OsVerdict::Healthy),
                    Some(1) => Some(OsVerdict::Warning),
                    Some(2) => Some(OsVerdict::Unhealthy),
                    _ => None,
                },
                nvme,
                ata,
                note: "admin",
            });
        }
        Ok(assess_all(meta, &disks, limits()))
    }

    pub fn trim(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let ssds = physical()?.iter().filter(|p| p.media_type == Some(4) && !matches!(p.bus_type, Some(14 | 15))).count();
        let off = |name| sys::reg_u32(r"SYSTEM\CurrentControlSet\Control\FileSystem", name).map(|v| v.is_some_and(|v| v != 0));
        let (ntfs, refs) = (off("DisableDeleteNotification")?, off("RefsDisableDeleteNotification")?);
        Ok(vec![assess_trim(meta, ssds, if ntfs || refs { Trim::WinOff { ntfs, refs } } else { Trim::WinOn })])
    }
}

#[cfg(target_os = "linux")]
mod live {
    use super::*;
    use crate::linux::sys as fs;

    /// `struct nvme_admin_cmd` from `<linux/nvme_ioctl.h>`.
    #[repr(C)]
    #[derive(Default)]
    struct AdminCmd {
        opcode: u8,
        flags: u8,
        rsvd1: u16,
        nsid: u32,
        cdw2: u32,
        cdw3: u32,
        metadata: u64,
        addr: u64,
        metadata_len: u32,
        data_len: u32,
        cdw10: u32,
        cdw11: u32,
        cdw12: u32,
        cdw13: u32,
        cdw14: u32,
        cdw15: u32,
        timeout_ms: u32,
        result: u32,
    }

    /// `_IOWR('N', 0x41, struct nvme_admin_cmd)`.
    const NVME_IOCTL_ADMIN_CMD: std::os::raw::c_ulong = 0xC048_4E41;

    unsafe extern "C" {
        fn ioctl(fd: std::os::raw::c_int, request: std::os::raw::c_ulong, ...) -> std::os::raw::c_int;
    }

    /// Get Log Page 02h (SMART / Health Information) for all namespaces. Read-only; needs root.
    fn nvme_log(ctrl: &str) -> Option<Vec<u8>> {
        use std::os::fd::AsRawFd;
        let dev = std::fs::File::open(format!("/dev/{ctrl}")).ok()?;
        let mut buf = vec![0u8; 512];
        let mut cmd = AdminCmd {
            opcode: 0x02,
            nsid: 0xFFFF_FFFF,
            addr: buf.as_mut_ptr() as u64,
            data_len: 512,
            // NUMDL (dwords - 1) in the high half, log id 02h in the low byte.
            cdw10: (127 << 16) | 0x02,
            ..Default::default()
        };
        let rc = unsafe { ioctl(dev.as_raw_fd(), NVME_IOCTL_ADMIN_CMD, &mut cmd as *mut AdminCmd) };
        (rc == 0).then_some(buf)
    }

    pub fn health(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let mut disks = Vec::new();
        for ctrl in fs::dir_names("/sys/class/nvme") {
            let name = fs::read_trimmed(&format!("/sys/class/nvme/{ctrl}/model")).unwrap_or_else(|| ctrl.clone());
            disks.push(Disk {
                name,
                bus: Bus::Nvme,
                os: None,
                nvme: nvme_log(&ctrl).as_deref().and_then(parse_nvme_log),
                ata: None,
                note: "admin",
            });
        }
        for dev in fs::dir_names("/sys/block").into_iter().filter(|d| d.starts_with("sd")) {
            // USB sticks and card readers are removable; only fixed drives are judged.
            if fs::read_trimmed(&format!("/sys/block/{dev}/removable")).as_deref() == Some("1") {
                continue;
            }
            let model = fs::read_trimmed(&format!("/sys/block/{dev}/device/model")).unwrap_or_default();
            let name = if model.is_empty() { dev.clone() } else { format!("{model} ({dev})") };
            disks.push(Disk { name, bus: Bus::Ata, os: None, nvme: None, ata: None, note: "sata_linux" });
        }
        Ok(assess_all(meta, &disks, limits()))
    }

    pub fn trim(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let ssds = fs::dir_names("/sys/block")
            .into_iter()
            .filter(|d| d.starts_with("sd") || d.starts_with("nvme"))
            .filter(|d| {
                fs::read_trimmed(&format!("/sys/block/{d}/queue/rotational")).as_deref() == Some("0")
                    && fs::read_trimmed(&format!("/sys/block/{d}/queue/discard_max_bytes")).is_some_and(|v| v != "0")
            })
            .count();
        let timer =
            fs::run("systemctl", &["is-enabled", "fstrim.timer"], Duration::from_secs(10)).is_some_and(|o| o.stdout.trim() == "enabled");
        let mounts = fs::read_trimmed("/proc/mounts").unwrap_or_default();
        Ok(vec![assess_trim(meta, ssds, linux_trim(timer, &mounts))])
    }
}

/// Linux TRIM state from the timer and `/proc/mounts`.
pub fn linux_trim(timer: bool, mounts: &str) -> Trim {
    let discard = mounts.lines().any(|l| l.split_whitespace().nth(3).is_some_and(|o| o.split(',').any(|o| o.starts_with("discard"))));
    if timer {
        Trim::LinuxTimer
    } else if discard {
        Trim::LinuxMount
    } else {
        Trim::LinuxOff
    }
}

/// `/dev/diskN` of every physical disk in `diskutil list physical`.
pub fn mac_physical_disks(list: &str) -> Vec<String> {
    list.lines()
        .filter(|l| l.contains("physical"))
        .filter_map(|l| l.strip_prefix("/dev/")?.split_whitespace().next().map(str::to_string))
        .collect()
}

/// `(name, SMART verdict)` from `diskutil info diskN`; the verdict is `None` when not supported.
pub fn mac_disk_info(info: &str) -> (String, Option<OsVerdict>) {
    let field =
        |name: &str| info.lines().find_map(|l| l.trim().strip_prefix(name)?.trim_start().strip_prefix(':').map(|v| v.trim().to_string()));
    let name = field("Device / Media Name").unwrap_or_else(|| "Disk".into());
    let verdict = match field("SMART Status").as_deref() {
        Some("Verified") => Some(OsVerdict::Healthy),
        Some("Failing") => Some(OsVerdict::Unhealthy),
        _ => None,
    };
    (name, verdict)
}

/// SSD TRIM support lines from `system_profiler SPNVMeDataType SPSerialATADataType`: (count, any off).
pub fn mac_trim(profile: &str) -> (usize, bool) {
    let values: Vec<&str> = profile.lines().filter_map(|l| l.trim().strip_prefix("TRIM Support:")).map(str::trim).collect();
    (values.len(), values.iter().any(|v| *v != "Yes"))
}

#[cfg(target_os = "macos")]
mod live {
    use super::*;

    fn run(cmd: &str, args: &[&str]) -> Result<String, CheckError> {
        let out = std::process::Command::new(cmd).args(args).output().map_err(|e| CheckError::Other(format!("{cmd}: {e}")))?;
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    pub fn health(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let mut disks = Vec::new();
        for dev in mac_physical_disks(&run("/usr/sbin/diskutil", &["list", "physical"])?) {
            let (name, os) = mac_disk_info(&run("/usr/sbin/diskutil", &["info", &dev])?);
            disks.push(Disk { name, bus: Bus::Other, os, nvme: None, ata: None, note: "mac" });
        }
        Ok(assess_all(meta, &disks, limits()))
    }

    pub fn trim(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let (ssds, off) = mac_trim(&run("/usr/sbin/system_profiler", &["SPNVMeDataType", "SPSerialATADataType"])?);
        Ok(vec![assess_trim(meta, ssds, if off { Trim::MacOff } else { Trim::MacOn })])
    }
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
mod live {
    use super::*;
    pub fn health(meta: &CheckMeta, _: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        Ok(vec![meta.not_applicable("Not supported on this system").key("sum.hw.disk.health.none", &[])])
    }
    pub use health as trim;
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_core::Status;

    fn meta(id: &str) -> CheckMeta {
        checks().into_iter().find(|c| c.meta().id == id).unwrap().meta().clone()
    }

    fn nvme_page(warn: u8, kelvin: u16, spare: u8, thresh: u8, used: u8, hours: u64, errors: u64) -> Vec<u8> {
        let mut b = vec![0u8; 512];
        b[0] = warn;
        b[1..3].copy_from_slice(&kelvin.to_le_bytes());
        (b[3], b[4], b[5]) = (spare, thresh, used);
        b[128..136].copy_from_slice(&hours.to_le_bytes());
        b[160..168].copy_from_slice(&errors.to_le_bytes());
        b
    }

    fn nvme_disk(page: &[u8]) -> Disk {
        Disk {
            name: "NVMe Example 1TB".into(),
            bus: Bus::Nvme,
            os: Some(OsVerdict::Healthy),
            nvme: parse_nvme_log(page),
            ata: None,
            note: "admin",
        }
    }

    #[test]
    fn data_file_parses() {
        let l = limits();
        assert!(l.nvme.used_warn < l.nvme.used_fail && l.ata.reallocated_warn < l.ata.reallocated_fail);
    }

    #[test]
    fn nvme_log_fields() {
        let h = parse_nvme_log(&nvme_page(0, 310, 100, 10, 3, 1234, 0)).unwrap();
        assert_eq!(
            h,
            NvmeHealth { critical_warning: 0, temp_c: 37, spare: 100, spare_threshold: 10, used: 3, media_errors: 0, power_on_hours: 1234 }
        );
        let mut big = nvme_page(0, 310, 100, 10, 3, 1, 0);
        big[144 + 24] = 1; // a high half in the media-errors counter (160..176) saturates
        assert_eq!(parse_nvme_log(&big).unwrap().media_errors, u64::MAX);
        assert_eq!(parse_nvme_log(&[0; 100]), None);
    }

    #[test]
    fn nvme_thresholds() {
        let (m, l) = (meta(HEALTH_ID), limits());
        let f = assess(&m, &nvme_disk(&nvme_page(0, 310, 100, 10, 3, 1234, 0)), l);
        assert_eq!(f.status, Status::Pass);
        assert_eq!(f.summary_key.as_ref().unwrap().key, "sum.hw.disk.health.nvme_ok");
        let warn = assess(&m, &nvme_disk(&nvme_page(0, 310, 100, 10, 85, 1, 0)), l);
        assert_eq!((warn.status, warn.severity), (Status::Warn, Severity::Medium));
        assert_eq!(warn.evidence["reasons"], "wear");
        assert_eq!(assess(&m, &nvme_disk(&nvme_page(0, 310, 100, 10, 3, 1, 2)), l).evidence["reasons"], "media_errors");
        assert_eq!(assess(&m, &nvme_disk(&nvme_page(0, 350, 100, 10, 3, 1, 0)), l).evidence["reasons"], "hot");
        for page in [nvme_page(0x01, 310, 100, 10, 3, 1, 0), nvme_page(0, 310, 5, 10, 3, 1, 0), nvme_page(0, 310, 100, 10, 100, 1, 0)] {
            let f = assess(&m, &nvme_disk(&page), l);
            assert_eq!((f.status, f.severity), (Status::Fail, Severity::High), "{:?}", f.evidence);
            assert!(f.summary_key.as_ref().unwrap().key.ends_with("nvme_failing"));
        }
        // A threshold of 0 means the drive sets none.
        assert_eq!(assess(&m, &nvme_disk(&nvme_page(0, 310, 0, 0, 3, 1, 0)), l).status, Status::Pass);
    }

    fn ata_table(attrs: &[(u8, u32)]) -> Vec<u8> {
        let mut b = vec![0u8; 512];
        for (i, (id, raw)) in attrs.iter().enumerate() {
            let o = 2 + 12 * i;
            b[o] = *id;
            b[o + 5..o + 9].copy_from_slice(&raw.to_le_bytes());
        }
        b
    }

    #[test]
    fn ata_thresholds() {
        let (m, l) = (meta(HEALTH_ID), limits());
        let disk = |attrs: &[(u8, u32)]| Disk {
            name: "SATA SSD".into(),
            bus: Bus::Ata,
            os: None,
            nvme: None,
            ata: parse_ata_smart(&ata_table(attrs)),
            note: "admin",
        };
        // Seagate-style packed hours: only the low 32 bits count.
        let s = parse_ata_smart(&ata_table(&[(9, 5000), (194, 0x0012_0024)])).unwrap();
        assert_eq!((s.power_on_hours, s.temp_c, s.reallocated), (Some(5000), Some(0x24), None));
        assert_eq!(assess(&m, &disk(&[(5, 0), (197, 0), (9, 100)]), l).status, Status::Pass);
        assert_eq!(assess(&m, &disk(&[(5, 3)]), l).status, Status::Warn);
        assert_eq!(assess(&m, &disk(&[(5, 150)]), l).status, Status::Fail);
        let f = assess(&m, &disk(&[(197, 1)]), l);
        assert_eq!((f.status, f.evidence["reasons"].as_str()), (Status::Fail, "pending_sectors"));
        assert_eq!(assess(&m, &disk(&[(198, 2)]), l).status, Status::Fail);
    }

    #[test]
    fn verdict_only_drives() {
        let (m, l) = (meta(HEALTH_ID), limits());
        let only = |os, note| Disk { name: "Drive".into(), bus: Bus::Other, os, nvme: None, ata: None, note };
        let key = |f: Finding| (f.status, f.summary_key.unwrap().key);
        assert_eq!(key(assess(&m, &only(Some(OsVerdict::Healthy), "admin"), l)), (Status::Pass, "sum.hw.disk.health.os_ok".into()));
        assert_eq!(key(assess(&m, &only(Some(OsVerdict::Warning), "admin"), l)), (Status::Warn, "sum.hw.disk.health.os_watch".into()));
        assert_eq!(key(assess(&m, &only(Some(OsVerdict::Unhealthy), "admin"), l)), (Status::Fail, "sum.hw.disk.health.os_failing".into()));
        assert_eq!(key(assess(&m, &only(Some(OsVerdict::Unhealthy), "mac"), l)), (Status::Fail, "sum.hw.disk.health.mac_failing".into()));
        assert_eq!(key(assess(&m, &only(None, "sata_linux"), l)), (Status::NotApplicable, "sum.hw.disk.health.not_read".into()));
        assert_eq!(key(assess(&m, &only(None, "admin"), l)), (Status::NotApplicable, "sum.hw.disk.health.no_access".into()));
        assert_eq!(assess_all(&m, &[], l)[0].status, Status::NotApplicable);
        // Windows' own "unhealthy" wins over clean counters.
        let mut d = nvme_disk(&nvme_page(0, 310, 100, 10, 3, 1, 0));
        d.os = Some(OsVerdict::Unhealthy);
        assert_eq!(assess(&m, &d, l).status, Status::Fail);
    }

    #[test]
    fn trim_states() {
        let m = meta(TRIM_ID);
        let both = Trim::WinOff { ntfs: true, refs: true };
        assert_eq!(assess_trim(&m, 0, both).status, Status::NotApplicable);
        assert_eq!(assess_trim(&m, 1, Trim::WinOn).status, Status::Pass);
        let off = assess_trim(&m, 2, Trim::WinOff { ntfs: false, refs: true });
        assert_eq!((off.evidence["ntfs"].as_str(), off.evidence["refs"].as_str()), ("on", "off"));
        assert_eq!((off.status, off.summary_key.unwrap().key.as_str()), (Status::Warn, "sum.hw.disk.trim.off"));
        let mounts = "/dev/nvme0n1p2 / ext4 rw,relatime,discard 0 0\n";
        assert_eq!(linux_trim(true, ""), Trim::LinuxTimer);
        assert_eq!(linux_trim(false, mounts), Trim::LinuxMount);
        assert_eq!(linux_trim(false, "/dev/sda1 / btrfs rw,discard=async,ssd 0 0\n"), Trim::LinuxMount);
        assert_eq!(linux_trim(false, "/dev/sda1 / ext4 rw,relatime 0 0\n"), Trim::LinuxOff);
        assert_eq!(assess_trim(&m, 1, Trim::LinuxOff).status, Status::Warn);
        assert_eq!(mac_trim("    TRIM Support: Yes\n    TRIM Support: No\n"), (2, true));
        assert_eq!(mac_trim("    TRIM Support: Yes\n"), (1, false));
        assert_eq!(assess_trim(&m, 1, Trim::MacOn).status, Status::Pass);
        assert_eq!(assess_trim(&m, 1, Trim::MacOff).summary_key.unwrap().key, "sum.hw.disk.trim.mac_off");
    }

    #[test]
    fn mac_parsers() {
        let list = "/dev/disk0 (internal, physical):\n   #: TYPE NAME\n/dev/disk3 (synthesized):\n/dev/disk4 (external, physical):\n";
        assert_eq!(mac_physical_disks(list), ["disk0", "disk4"]);
        let info = "   Device / Media Name:      APPLE SSD AP0512Z\n   SMART Status:             Verified\n";
        assert_eq!(mac_disk_info(info), ("APPLE SSD AP0512Z".into(), Some(OsVerdict::Healthy)));
        assert_eq!(mac_disk_info("   SMART Status:   Not Supported\n").1, None);
        assert_eq!(mac_disk_info("   SMART Status:   Failing\n").1, Some(OsVerdict::Unhealthy));
    }
}
