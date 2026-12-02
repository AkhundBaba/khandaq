//! CapabilityAccessManager ConsentStore: per-app camera/microphone/location
//! history and the privacy switches.
//!
//! Layout under `Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\<cap>`:
//! - `Value` (`Allow`/`Deny`): the all-apps switch (HKCU) or device switch (HKLM).
//! - `<PackageFamilyName>\{Value, LastUsedTimeStart, LastUsedTimeStop}` for packaged apps.
//! - `NonPackaged\Value`: "Let desktop apps access", and
//!   `NonPackaged\C:#path#app.exe\{...}` for desktop apps.
//!
//! The agent runs as a service, where HKCU is the service account's hive, so
//! every loaded user hive under `HKEY_USERS` is read (those the caller may
//! open); HKCU is the fallback.

use std::collections::HashMap;

use khandaq_core::CheckError;
use winreg::RegKey;
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ, KEY_SET_VALUE};

use super::trust;
use crate::privacy::{self, AppUsage, Capability, Signature, Switches};

pub(crate) const CONSENT: &str = r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore";
const PROFILE_LIST: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
const APP_PRIVACY_POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows\AppPrivacy";

/// A user registry hive.
pub(crate) struct Hive {
    pub root: RegKey,
    pub sid: Option<String>,
    pub user: Option<String>,
}

/// Interactive user SIDs: local/domain accounts and Entra ID accounts.
fn is_user_sid(name: &str) -> bool {
    (name.starts_with("S-1-5-21-") || name.starts_with("S-1-12-1-")) && !name.ends_with("_Classes")
}

/// Account name from the profile path (`C:\Users\amr` → `amr`).
fn profile_user(sid: &str) -> Option<String> {
    RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey(format!(r"{PROFILE_LIST}\{sid}"))
        .and_then(|k| k.get_value::<String, _>("ProfileImagePath"))
        .ok()
        .map(|p| privacy::file_name(&p).to_string())
}

/// Loaded user hives the caller can read, or HKCU when none can be.
pub(crate) fn user_hives() -> Vec<Hive> {
    let hku = RegKey::predef(HKEY_USERS);
    let mut out: Vec<Hive> = hku
        .enum_keys()
        .filter_map(Result::ok)
        .filter(|n| is_user_sid(n))
        .filter_map(|sid| {
            let root = hku.open_subkey_with_flags(&sid, KEY_READ).ok()?;
            root.open_subkey(CONSENT).ok()?;
            Some(Hive { root, user: profile_user(&sid), sid: Some(sid) })
        })
        .collect();
    if out.is_empty() {
        out.push(Hive { root: RegKey::predef(HKEY_CURRENT_USER), sid: None, user: None });
    }
    out
}

/// Per-app usage for the given capabilities across all readable user hives.
pub(crate) fn app_usages(caps: &[Capability], check_signatures: bool) -> Result<Vec<AppUsage>, CheckError> {
    let mut signatures: HashMap<String, Signature> = HashMap::new();
    let mut out = Vec::new();
    for hive in user_hives() {
        for &cap in caps {
            let Ok(store) = hive.root.open_subkey(format!(r"{CONSENT}\{}", cap.store_name())) else { continue };
            for key in store.enum_keys().filter_map(Result::ok).filter(|k| k != "NonPackaged") {
                if let Ok(entry) = store.open_subkey(&key) {
                    out.extend(usage(&hive, cap, &entry, key, true, None));
                }
            }
            let Ok(np) = store.open_subkey("NonPackaged") else { continue };
            for key in np.enum_keys().filter_map(Result::ok) {
                let Ok(entry) = np.open_subkey(&key) else { continue };
                let path = privacy::decode_nonpackaged(&key);
                let sig = if check_signatures && cap != Capability::Location {
                    *signatures.entry(path.clone()).or_insert_with(|| trust::signature(&path))
                } else {
                    Signature::NotChecked
                };
                out.extend(usage(&hive, cap, &entry, key, false, Some((path, sig))));
            }
        }
    }
    Ok(out)
}

fn usage(
    hive: &Hive,
    capability: Capability,
    entry: &RegKey,
    key: String,
    packaged: bool,
    path: Option<(String, Signature)>,
) -> Option<AppUsage> {
    let start = entry.get_value::<u64, _>("LastUsedTimeStart").ok().and_then(privacy::filetime_to_utc);
    let stop = entry.get_value::<u64, _>("LastUsedTimeStop").ok().and_then(privacy::filetime_to_utc);
    // Entries without a start time were granted but never used.
    start?;
    let denied = entry.get_value::<String, _>("Value").is_ok_and(|v| v.eq_ignore_ascii_case("deny"));
    let (path, signature) = match path {
        Some((p, s)) => (Some(p), s),
        None => (None, Signature::NotChecked),
    };
    let app = match &path {
        Some(p) => privacy::file_name(p).to_string(),
        None => privacy::package_display_name(&key),
    };
    Some(AppUsage {
        capability,
        app,
        key: Some(key),
        path,
        packaged,
        user: hive.user.clone(),
        user_sid: hive.sid.clone(),
        last_start: start,
        last_stop: stop,
        in_use: privacy::in_use(start, stop),
        denied,
        pid: None,
        signature,
    })
}

/// The privacy switches for one capability, as seen by the first user hive.
pub(crate) fn switches(cap: Capability) -> Result<Switches, CheckError> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let store = format!(r"{CONSENT}\{}", cap.store_name());
    let value = |root: &RegKey, path: &str| root.open_subkey(path).and_then(|k| k.get_value::<String, _>("Value")).ok();
    let hive = user_hives().into_iter().next();
    let policy_name = match cap {
        Capability::Camera => "LetAppsAccessCamera",
        Capability::Microphone => "LetAppsAccessMicrophone",
        Capability::Location => "LetAppsAccessLocation",
    };
    Ok(Switches {
        device: value(&hklm, &store),
        apps: hive.as_ref().and_then(|h| value(&h.root, &store)),
        desktop_apps: hive.as_ref().and_then(|h| value(&h.root, &format!(r"{store}\NonPackaged"))),
        policy: hklm.open_subkey(APP_PRIVACY_POLICY).and_then(|k| k.get_value::<u32, _>(policy_name)).ok(),
    })
}

/// Registry path of one app's consent entry, relative to the user hive.
fn app_path(cap: Capability, app_key: &str) -> String {
    // NonPackaged keys are paths with `#` separators (`C:#...`); packaged ones are family names.
    if app_key.contains('#') {
        format!(r"{CONSENT}\{}\NonPackaged\{app_key}", cap.store_name())
    } else {
        format!(r"{CONSENT}\{}\{app_key}", cap.store_name())
    }
}

fn hive_root(user_sid: Option<&str>) -> Result<RegKey, CheckError> {
    match user_sid {
        Some(sid) if is_user_sid(sid) => Ok(RegKey::predef(HKEY_USERS)
            .open_subkey(sid)
            .map_err(|e| CheckError::Registry(format!("cannot open the hive of {sid}: {e} (is that user signed in?)")))?),
        Some(sid) => Err(CheckError::Other(format!("not a user SID: {sid}"))),
        None => Ok(RegKey::predef(HKEY_CURRENT_USER)),
    }
}

/// Current per-app `Value`; `Err` when the app has no entry.
pub(crate) fn app_value(cap: Capability, app_key: &str, user_sid: Option<&str>) -> Result<Option<String>, CheckError> {
    let entry = hive_root(user_sid)?
        .open_subkey(app_path(cap, app_key))
        .map_err(|e| CheckError::Registry(format!("no {} entry for {app_key}: {e}", cap.label())))?;
    Ok(entry.get_value::<String, _>("Value").ok())
}

fn open_for_write(cap: Capability, app_key: &str, user_sid: Option<&str>) -> Result<RegKey, CheckError> {
    hive_root(user_sid)?
        .open_subkey_with_flags(app_path(cap, app_key), KEY_SET_VALUE)
        .map_err(|e| CheckError::Registry(format!("cannot open {} entry for {app_key}: {e}", cap.label())))
}

/// Whether the caller may change the entry (opening for write changes nothing).
pub(crate) fn can_set_app_value(cap: Capability, app_key: &str, user_sid: Option<&str>) -> bool {
    open_for_write(cap, app_key, user_sid).is_ok()
}

/// Sets the per-app `Value` (`Allow`/`Deny`) on an existing entry.
pub(crate) fn set_app_value(cap: Capability, app_key: &str, user_sid: Option<&str>, value: &str) -> Result<(), CheckError> {
    let entry = open_for_write(cap, app_key, user_sid)?;
    entry.set_value("Value", &value.to_string()).map_err(|e| CheckError::Registry(format!("cannot set Value for {app_key}: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sid_filter_and_paths() {
        assert!(is_user_sid("S-1-5-21-1-2-3-1001"));
        assert!(is_user_sid("S-1-12-1-1-2-3-4"));
        assert!(!is_user_sid("S-1-5-21-1-2-3-1001_Classes"));
        assert!(!is_user_sid("S-1-5-18"));
        assert!(app_path(Capability::Microphone, r"C:#x#a.exe").ends_with(r"microphone\NonPackaged\C:#x#a.exe"));
        assert!(app_path(Capability::Camera, "MSTeams_8wekyb3d8bbwe").ends_with(r"webcam\MSTeams_8wekyb3d8bbwe"));
    }

    #[test]
    fn live_read_does_not_fail() {
        let usages = app_usages(&Capability::ALL, false).unwrap();
        for u in usages {
            assert!(u.last_start.is_some());
        }
        for c in Capability::ALL {
            switches(c).unwrap();
        }
    }
}
