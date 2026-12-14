//! Full-disk encryption of the root filesystem: LUKS/dm-crypt somewhere below
//! `/` in the block-device tree (`lsblk`), or ZFS native encryption.

use khandaq_core::{Check, CheckMeta, Finding, Severity};
use serde::Deserialize;

use super::{Spec, probe};
use crate::util::with_severity;

pub fn checks() -> Vec<Box<dyn Check>> {
    vec![
        Spec {
            id: "os.encryption.root_volume",
            title: "Root filesystem encryption",
            severity: Severity::High,
            description: "Without full-disk encryption (LUKS), anyone holding the disk can read all data on it.",
            requires_admin: false,
            interval_mins: 6 * 60,
            wsl_skip: Some("the WSL disk lives on the Windows host, which BitLocker covers"),
        }
        .build(probe!(live::root_volume)),
    ]
}

/// One node of `lsblk -J -o NAME,TYPE,MOUNTPOINT,FSTYPE`.
#[derive(Debug, Clone, Deserialize)]
pub struct BlockDevice {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: Option<String>,
    pub mountpoint: Option<String>,
    /// lsblk 2.37+ also prints the full list.
    #[serde(default)]
    pub mountpoints: Vec<Option<String>>,
    pub fstype: Option<String>,
    #[serde(default)]
    pub children: Vec<BlockDevice>,
}

impl BlockDevice {
    fn mounted_at(&self, path: &str) -> bool {
        self.mountpoint.as_deref() == Some(path) || self.mountpoints.iter().any(|m| m.as_deref() == Some(path))
    }

    fn is_crypt(&self) -> bool {
        self.kind.as_deref() == Some("crypt") || self.fstype.as_deref() == Some("crypto_LUKS")
    }

    fn label(&self) -> String {
        format!("{} ({})", self.name, self.kind.as_deref().unwrap_or("?"))
    }
}

#[derive(Debug, Deserialize)]
struct Lsblk {
    blockdevices: Vec<BlockDevice>,
}

pub fn parse_lsblk(json: &str) -> Option<Vec<BlockDevice>> {
    serde_json::from_str::<Lsblk>(json).ok().map(|l| l.blockdevices)
}

/// The chain from a top-level disk down to the device mounted at `/`.
pub fn root_chain(devices: &[BlockDevice]) -> Option<Vec<&BlockDevice>> {
    for dev in devices {
        if dev.mounted_at("/") {
            return Some(vec![dev]);
        }
        if let Some(mut chain) = root_chain(&dev.children) {
            chain.insert(0, dev);
            return Some(chain);
        }
    }
    None
}

/// Source device and filesystem type of `/` from `/proc/mounts` (last mount wins).
pub fn root_mount(proc_mounts: &str) -> Option<(String, String)> {
    proc_mounts.lines().rev().find_map(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        (f.len() >= 3 && f[1] == "/").then(|| (f[0].to_string(), f[2].to_string()))
    })
}

/// What could be learned about the root filesystem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RootStorage {
    /// Block-device chain from disk to `/`, e.g. ["nvme0n1 (disk)", "nvme0n1p3 (part)", "dm_crypt-0 (crypt)", ...].
    Block {
        chain: Vec<String>,
        encrypted: bool,
    },
    /// ZFS dataset and its `encryption` property ("off" or a cipher).
    Zfs {
        dataset: String,
        encryption: Option<String>,
    },
    Unknown {
        source: String,
        fstype: String,
    },
}

pub fn classify(devices: Option<&[BlockDevice]>, root: Option<(String, String)>, zfs_encryption: Option<String>) -> RootStorage {
    if let Some(chain) = devices.and_then(root_chain) {
        return RootStorage::Block { encrypted: chain.iter().any(|d| d.is_crypt()), chain: chain.iter().map(|d| d.label()).collect() };
    }
    match root {
        Some((dataset, fstype)) if fstype == "zfs" => RootStorage::Zfs { dataset, encryption: zfs_encryption },
        Some((source, fstype)) => RootStorage::Unknown { source, fstype },
        None => RootStorage::Unknown { source: "?".into(), fstype: "?".into() },
    }
}

/// Whether the root file system is encrypted; `None` when it cannot be told.
pub fn is_encrypted(storage: &RootStorage) -> Option<bool> {
    match storage {
        RootStorage::Block { encrypted, .. } => Some(*encrypted),
        RootStorage::Zfs { encryption: Some(e), .. } => Some(e != "off" && e != "-"),
        _ => None,
    }
}

pub fn evaluate(meta: &CheckMeta, storage: &RootStorage, is_server: bool) -> Finding {
    // A stolen laptop is the main threat; servers usually sit in a locked room.
    let severity = if is_server { Severity::Medium } else { Severity::High };
    let remediation =
        "Encryption cannot be turned on in place: back up, reinstall with \"Encrypt the new Ubuntu installation\" (LUKS), and restore.";
    match storage {
        RootStorage::Block { chain, encrypted: true } => meta
            .pass("The root filesystem is on an encrypted (LUKS/dm-crypt) volume")
            .key("sum.os.encryption.root_volume.luks", &[])
            .evidence("chain", chain.join(" > ")),
        RootStorage::Block { chain, encrypted: false } => with_severity(
            meta.fail("The root filesystem is not encrypted")
                .key("sum.os.encryption.root_volume.off", &[])
                .evidence("chain", chain.join(" > "))
                .remediation(remediation),
            severity,
        ),
        RootStorage::Zfs { dataset, encryption: Some(e) } if e != "off" && e != "-" => meta
            .pass(format!("The root ZFS dataset uses native encryption ({e})"))
            .key("sum.os.encryption.root_volume.zfs_on", &[("method", e.as_str())])
            .evidence("dataset", dataset),
        RootStorage::Zfs { dataset, encryption: Some(_) } => with_severity(
            meta.fail("The root ZFS dataset is not encrypted")
                .key("sum.os.encryption.root_volume.zfs_off", &[])
                .evidence("dataset", dataset)
                .remediation(remediation),
            severity,
        ),
        RootStorage::Zfs { dataset, encryption: None } => meta
            .error("Could not read the root ZFS dataset's encryption property")
            .key("sum.os.encryption.root_volume.zfs_unknown", &[])
            .evidence("dataset", dataset),
        RootStorage::Unknown { source, fstype } => meta
            .error("Could not find the block device behind the root filesystem")
            .key("sum.os.encryption.root_volume.unknown", &[])
            .evidence("source", source)
            .evidence("fstype", fstype),
    }
}

#[cfg(target_os = "linux")]
pub(crate) mod live {
    use std::time::Duration;

    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};

    use super::{classify, parse_lsblk, root_mount};
    use crate::linux::sys;

    fn storage() -> super::RootStorage {
        let devices = sys::run("lsblk", &["-J", "-o", "NAME,TYPE,MOUNTPOINT,FSTYPE"], Duration::from_secs(15))
            .ok()
            .and_then(|o| parse_lsblk(&o.stdout));
        let root = sys::read("/proc/mounts").and_then(|m| root_mount(&m));
        let zfs = match &root {
            Some((dataset, fstype)) if fstype == "zfs" => {
                sys::run("zfs", &["get", "-H", "-o", "value", "encryption", dataset], Duration::from_secs(15))
                    .ok()
                    .filter(|o| o.ok())
                    .map(|o| o.stdout.trim().to_string())
            }
            _ => None,
        };
        classify(devices.as_deref(), root, zfs)
    }

    /// Whether the root file system is encrypted, for other checks (`os.storage.dumps`).
    pub fn root_encrypted() -> Option<bool> {
        super::is_encrypted(&storage())
    }

    pub fn root_volume(meta: &CheckMeta, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let storage = storage();
        Ok(vec![super::evaluate(meta, &storage, ctx.platform.edition.is_server())])
    }
}

#[cfg(test)]
mod tests {
    use khandaq_core::Status;

    use super::*;
    use crate::linux::tests::meta;

    // Ubuntu 24.04 desktop installed with "Encrypt with LVM".
    const LUKS: &str = r#"{"blockdevices": [
        {"name": "nvme0n1", "type": "disk", "mountpoint": null, "fstype": null, "children": [
            {"name": "nvme0n1p1", "type": "part", "mountpoint": "/boot/efi", "fstype": "vfat"},
            {"name": "nvme0n1p2", "type": "part", "mountpoint": "/boot", "fstype": "ext4"},
            {"name": "nvme0n1p3", "type": "part", "mountpoint": null, "fstype": "crypto_LUKS", "children": [
                {"name": "dm_crypt-0", "type": "crypt", "mountpoint": null, "fstype": "LVM2_member", "children": [
                    {"name": "ubuntu--vg-ubuntu--lv", "type": "lvm", "mountpoint": "/", "fstype": "ext4"}
                ]}
            ]}
        ]}
    ]}"#;

    // Ubuntu Server default (LVM, no encryption), lsblk 2.39 with mountpoints.
    const PLAIN: &str = r#"{"blockdevices": [
        {"name": "sda", "type": "disk", "mountpoint": null, "mountpoints": [null], "fstype": null, "children": [
            {"name": "sda1", "type": "part", "mountpoint": null, "mountpoints": [null], "fstype": null},
            {"name": "sda3", "type": "part", "mountpoint": null, "mountpoints": [null], "fstype": "LVM2_member", "children": [
                {"name": "ubuntu--vg-ubuntu--lv", "type": "lvm", "mountpoint": "/", "mountpoints": ["/"], "fstype": "ext4"}
            ]}
        ]},
        {"name": "loop0", "type": "loop", "mountpoint": "/snap/core22/1663", "fstype": "squashfs"}
    ]}"#;

    #[test]
    fn lsblk_parsing() {
        let devs = parse_lsblk(LUKS).unwrap();
        let chain: Vec<String> = root_chain(&devs).unwrap().iter().map(|d| d.name.clone()).collect();
        assert_eq!(chain, vec!["nvme0n1", "nvme0n1p3", "dm_crypt-0", "ubuntu--vg-ubuntu--lv"]);
        assert!(matches!(classify(Some(&devs), None, None), RootStorage::Block { encrypted: true, .. }));
        let plain = parse_lsblk(PLAIN).unwrap();
        assert!(matches!(classify(Some(&plain), None, None), RootStorage::Block { encrypted: false, .. }));
        assert!(parse_lsblk("nope").is_none());
    }

    #[test]
    fn zfs_and_fallbacks() {
        let mounts = "rpool/ROOT/ubuntu_abc / zfs rw,relatime 0 0\nbpool/BOOT/ubuntu_abc /boot zfs rw 0 0\n";
        let root = root_mount(mounts);
        assert_eq!(root, Some(("rpool/ROOT/ubuntu_abc".into(), "zfs".into())));
        let s = classify(Some(&[]), root.clone(), Some("aes-256-gcm".into()));
        assert_eq!(s, RootStorage::Zfs { dataset: "rpool/ROOT/ubuntu_abc".into(), encryption: Some("aes-256-gcm".into()) });
        let m = meta(Severity::High);
        assert_eq!(evaluate(&m, &s, false).status, Status::Pass);
        let off = classify(None, root, Some("off".into()));
        assert_eq!(evaluate(&m, &off, false).status, Status::Fail);
        let overlay = classify(None, root_mount("overlay / overlay rw 0 0\n"), None);
        assert_eq!(evaluate(&m, &overlay, false).status, Status::Error);
        assert_eq!((is_encrypted(&s), is_encrypted(&off), is_encrypted(&overlay)), (Some(true), Some(false), None));
    }

    #[test]
    fn severity_by_role() {
        let m = meta(Severity::High);
        let plain = parse_lsblk(PLAIN).unwrap();
        let s = classify(Some(&plain), None, None);
        assert_eq!(evaluate(&m, &s, false).severity, Severity::High);
        let f = evaluate(&m, &s, true);
        assert_eq!((f.status, f.severity), (Status::Fail, Severity::Medium));
        assert!(f.evidence["chain"].contains("sda3 (part)"));
    }
}
