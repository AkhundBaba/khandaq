//! The update trust state ([`TrustStore`]: sequences, highest version,
//! learned and retired keys), kept twice so a reinstall cannot reset
//! rollback, freeze or downgrade protection (`packaging/UPDATES.md`, "Trust
//! state: two ledgers"):
//!
//! - `state/update-trust.json` in the data folder;
//! - a system copy no uninstall touches, like the licence ledger: the
//!   `Trust` value of `HKLM\SOFTWARE\Akhund Baba\Al-Khandaq Updates` on
//!   Windows, `/var/lib/khandaq-update/trust.json` elsewhere.
//!
//! Both are read and merged ([`TrustStore::merged`]) before every check and
//! both written after it. Learned keys in either copy are trusted as they
//! are, so both copies are writable by administrators/root only (the
//! registry key under HKLM, the directory 0700 root), like the data folder.

use std::sync::{Arc, Mutex};

use khandaq_update::TrustStore;

use super::{TRUST, read_json, write_json};
use crate::paths::Paths;

/// Where the system copy lives.
#[derive(Clone)]
pub enum Ledger {
    /// Registry (Windows) or `/var/lib/khandaq-update` (Linux and macOS).
    System,
    /// Tests.
    #[allow(dead_code)]
    Memory(Arc<Mutex<Option<TrustStore>>>),
}

impl Ledger {
    fn read(&self) -> Option<TrustStore> {
        match self {
            Ledger::System => system::read().and_then(|t| serde_json::from_str(&t).ok()),
            Ledger::Memory(m) => super::lock(m).clone(),
        }
    }

    fn write(&self, store: &TrustStore) -> std::io::Result<()> {
        match self {
            Ledger::System => system::write(&serde_json::to_string(store).map_err(std::io::Error::other)?),
            Ledger::Memory(m) => {
                *super::lock(m) = Some(store.clone());
                Ok(())
            }
        }
    }
}

/// Both copies, merged to the stricter state.
pub fn load(paths: &Paths, ledger: &Ledger) -> TrustStore {
    TrustStore::merged(read_json(&paths.state_dir().join(TRUST)), ledger.read())
}

/// Writes both copies. The data folder copy must succeed; the system copy
/// is logged on failure (a non-elevated development run, say).
pub fn save(paths: &Paths, ledger: &Ledger, store: &TrustStore) -> Result<(), String> {
    write_json(paths, TRUST, store).map_err(|e| format!("saving {TRUST}: {e}"))?;
    if let Err(e) = ledger.write(store) {
        tracing::warn!(error = %e, "could not write the system copy of the update trust ledger");
    }
    Ok(())
}

#[cfg(windows)]
mod system {
    use std::io;

    use winreg::RegKey;
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY, KEY_WRITE};

    /// Not under `...\Al-Khandaq`, and no installer component writes it, so
    /// no uninstall or upgrade removes it.
    const KEY: &str = r"SOFTWARE\Akhund Baba\Al-Khandaq Updates";
    const VALUE: &str = "Trust";

    pub fn read() -> Option<String> {
        let key = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(KEY, KEY_READ | KEY_WOW64_64KEY).ok()?;
        key.get_value::<String, _>(VALUE).ok()
    }

    pub fn write(json: &str) -> io::Result<()> {
        let (key, _) = RegKey::predef(HKEY_LOCAL_MACHINE).create_subkey_with_flags(KEY, KEY_READ | KEY_WRITE | KEY_WOW64_64KEY)?;
        key.set_value(VALUE, &json)
    }
}

#[cfg(not(windows))]
mod system {
    use std::io::{self, Write};
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    use std::path::Path;

    /// Outside `/var/lib/khandaq`, which `apt purge` deletes.
    const DIR: &str = "/var/lib/khandaq-update";
    const FILE: &str = "/var/lib/khandaq-update/trust.json";

    pub fn read() -> Option<String> {
        std::fs::read_to_string(FILE).ok()
    }

    pub fn write(json: &str) -> io::Result<()> {
        if !Path::new(DIR).is_dir() {
            std::fs::DirBuilder::new().mode(0o700).create(DIR)?;
        }
        let tmp = format!("{FILE}.tmp");
        let _ = std::fs::remove_file(&tmp);
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
        f.write_all(json.as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&tmp, FILE)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reinstall_keeps_the_system_copy() {
        let dir = std::env::temp_dir().join(format!("kq-trust-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let paths = Paths::new(dir.clone());
        let ledger = Ledger::Memory(Default::default());
        let mut store = TrustStore::default();
        store.channels.insert("release/stable".into(), khandaq_update::ChannelState { sequence: 9, ..Default::default() });
        save(&paths, &ledger, &store).unwrap();
        assert_eq!(load(&paths, &ledger), store);
        // Uninstall removed the data folder; the system copy brings it back.
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(load(&paths, &ledger).channel(khandaq_update::Kind::Release, "stable").unwrap().sequence, 9);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
