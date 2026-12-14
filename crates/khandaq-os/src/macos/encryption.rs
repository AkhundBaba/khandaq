//! FileVault full-disk encryption of the startup volume (`fdesetup status`).
//! Shares its id with the Linux LUKS check so reports read the same.

use khandaq_core::{Check, CheckMeta, Finding, Severity};

use super::{Spec, probe};

pub fn checks() -> Vec<Box<dyn Check>> {
    vec![
        Spec {
            id: "os.encryption.root_volume",
            title: "FileVault disk encryption",
            severity: Severity::High,
            description: "Without FileVault, anyone holding the Mac or its disk can read all data on it.",
            requires_admin: false,
            interval_mins: 6 * 60,
        }
        .build(probe!(live::filevault)),
    ]
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileVault {
    On,
    Off,
    /// Turned on, but encryption starts at the next restart.
    PendingRestart,
    Encrypting,
    Decrypting,
    Unknown(String),
}

/// Parses the first line of `fdesetup status`, e.g. "FileVault is On." or
/// "FileVault is Off, but will be enabled after the next restart.".
pub fn parse_status(text: &str) -> FileVault {
    let first = text.lines().next().unwrap_or("").trim();
    let lower = text.to_ascii_lowercase();
    if lower.contains("encryption in progress") {
        FileVault::Encrypting
    } else if lower.contains("decryption in progress") {
        FileVault::Decrypting
    } else if lower.contains("will be enabled after the next restart") {
        FileVault::PendingRestart
    } else if first.starts_with("FileVault is On") {
        FileVault::On
    } else if first.starts_with("FileVault is Off") {
        FileVault::Off
    } else {
        FileVault::Unknown(first.to_string())
    }
}

/// Encrypted only when FileVault is fully on; `None` while it is converting or unreadable.
pub fn is_on(state: &FileVault) -> Option<bool> {
    match state {
        FileVault::On => Some(true),
        FileVault::Off | FileVault::PendingRestart => Some(false),
        _ => None,
    }
}

pub fn evaluate(meta: &CheckMeta, state: &FileVault, raw: &str) -> Finding {
    let raw = raw.trim();
    let remediation = "Open System Settings > Privacy & Security > FileVault and turn it on. Keep the recovery key somewhere safe.";
    match state {
        FileVault::On => meta.pass("FileVault is on").key("sum.os.encryption.root_volume.mac_on", &[]).evidence("fdesetup", raw),
        FileVault::PendingRestart => meta
            .warn("FileVault turns on at the next restart")
            .key("sum.os.encryption.root_volume.mac_pending_restart", &[])
            .evidence("fdesetup", raw)
            .remediation("Restart the Mac to start encryption."),
        FileVault::Encrypting => meta
            .warn("FileVault is still encrypting the disk")
            .key("sum.os.encryption.root_volume.mac_encrypting", &[])
            .evidence("fdesetup", raw),
        FileVault::Decrypting => meta
            .fail("FileVault is being turned off (decryption in progress)")
            .key("sum.os.encryption.root_volume.mac_decrypting", &[])
            .evidence("fdesetup", raw)
            .remediation(remediation),
        FileVault::Off => meta
            .fail("FileVault is off: the disk is not encrypted")
            .key("sum.os.encryption.root_volume.mac_off", &[])
            .evidence("fdesetup", raw)
            .remediation(remediation),
        FileVault::Unknown(line) => meta
            .error("Could not read the FileVault state")
            .key("sum.os.encryption.root_volume.mac_unknown", &[])
            .evidence("fdesetup", line),
    }
}

#[cfg(target_os = "macos")]
pub(crate) mod live {
    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};

    use super::{evaluate, parse_status};
    use crate::macos::run_tool;

    /// Whether FileVault protects the disk, for other checks (`os.storage.dumps`).
    pub fn filevault_on(meta: &CheckMeta) -> Option<bool> {
        super::is_on(&parse_status(&run_tool(meta, "fdesetup", &["status"]).ok()?))
    }

    pub fn filevault(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        Ok(vec![match run_tool(meta, "fdesetup", &["status"]) {
            Ok(out) => evaluate(meta, &parse_status(&out), &out),
            Err(finding) => finding,
        }])
    }
}

#[cfg(test)]
mod tests {
    use khandaq_core::Status;

    use super::*;
    use crate::macos::tests::meta;

    #[test]
    fn encrypted_for_other_checks() {
        assert_eq!(is_on(&FileVault::On), Some(true));
        assert_eq!(is_on(&FileVault::PendingRestart), Some(false));
        assert_eq!(is_on(&FileVault::Encrypting), None);
    }

    #[test]
    fn fdesetup_states() {
        let m = meta(Severity::High);
        let cases = [
            ("FileVault is On.\n", FileVault::On, Status::Pass),
            ("FileVault is Off.\n", FileVault::Off, Status::Fail),
            ("FileVault is Off, but will be enabled after the next restart.\n", FileVault::PendingRestart, Status::Warn),
            ("FileVault is On.\nEncryption in progress: Percent completed = 42.1\n", FileVault::Encrypting, Status::Warn),
            ("FileVault is On.\nDecryption in progress: Percent completed = 10.0\n", FileVault::Decrypting, Status::Fail),
            ("", FileVault::Unknown(String::new()), Status::Error),
        ];
        for (text, state, status) in cases {
            assert_eq!(parse_status(text), state, "{text}");
            assert_eq!(evaluate(&m, &state, text).status, status, "{text}");
        }
    }
}
