//! Everything the agent hosts, collected from the domain and feature crates.
//!
//! One function per kind. Each concatenates the crates' lists; `collect`
//! then drops whatever does not target this platform, so the rest of the
//! agent never sees a check, action or monitor it cannot run.
//!
//! MERGE POINT: feature crates add themselves here, e.g.
//! `actions.extend(khandaq_patch::actions());` and
//! `monitors.extend(khandaq_av::monitors());`, plus the dependency in
//! `Cargo.toml`. Nothing else in the agent needs to change.

use khandaq_core::{Action, Check, Monitor, PlatformInfo};

use crate::policy::AutoPolicy;

/// What the agent runs on this machine, already filtered by platform.
pub struct Registry {
    pub checks: Vec<Box<dyn Check>>,
    pub actions: Vec<Box<dyn Action>>,
    pub monitors: Vec<Box<dyn Monitor>>,
    /// Automatic-approval policies: the update settings' automatic installs.
    pub policies: Vec<Box<dyn AutoPolicy>>,
}

pub fn checks() -> Vec<Box<dyn Check>> {
    let mut checks = Vec::new();
    checks.extend(khandaq_hardware::checks());
    checks.extend(khandaq_os::checks());
    checks.extend(khandaq_software::checks());
    checks.extend(khandaq_network::checks());
    checks.extend(khandaq_patch::checks());
    checks.extend(khandaq_devices::checks());
    checks.extend(khandaq_remote::checks());
    checks.extend(khandaq_av::checks());
    checks.extend(khandaq_ai::checks());
    // MERGE POINT: checks.extend(khandaq_<feature>::checks());
    #[cfg(feature = "demo")]
    checks.extend(crate::demo::checks());
    checks
}

pub fn actions() -> Vec<Box<dyn Action>> {
    #[allow(unused_mut)]
    let mut actions: Vec<Box<dyn Action>> = Vec::new();
    actions.extend(khandaq_os::actions());
    actions.extend(khandaq_patch::actions());
    actions.extend(khandaq_devices::actions());
    actions.extend(khandaq_remote::actions());
    actions.extend(khandaq_av::actions());
    // MERGE POINT: actions.extend(khandaq_patch::actions());
    #[cfg(feature = "demo")]
    actions.extend(crate::demo::actions());
    actions
}

pub fn monitors() -> Vec<Box<dyn Monitor>> {
    #[allow(unused_mut)]
    let mut monitors: Vec<Box<dyn Monitor>> = Vec::new();
    monitors.extend(khandaq_patch::monitors());
    monitors.extend(khandaq_devices::monitors());
    monitors.extend(khandaq_remote::monitors());
    // The behaviour engine names AI agents with khandaq-ai's catalogue, which it cannot depend on.
    let net = &khandaq_ai::scan::catalogue().network;
    khandaq_av::behaviour::set_agent_matcher(std::sync::Arc::new(|image: &str, cmd: &str| khandaq_ai::net::agent_name(image, cmd, net)));
    monitors.extend(khandaq_av::monitors());
    monitors.extend(khandaq_ai::monitors());
    // MERGE POINT: monitors.extend(khandaq_av::monitors());
    #[cfg(feature = "demo")]
    monitors.extend(crate::demo::monitors());
    monitors
}

pub fn policies() -> Vec<Box<dyn AutoPolicy>> {
    vec![
        // Installs nothing until the update settings say "automatic".
        Box::new(crate::updates::UpdatesPolicy),
        // Quarantines Malicious detections from the file watch, USB and scheduled scans.
        Box::new(crate::av_policy::AvResponsePolicy::default()),
        // Starts the scheduled quick scan when it is due.
        Box::new(crate::av_policy::AvSchedulePolicy),
    ]
}

/// Everything above, minus what does not target `platform`.
pub fn collect(platform: &PlatformInfo) -> Registry {
    Registry {
        checks: checks().into_iter().filter(|c| c.meta().targets.includes(platform)).collect(),
        actions: actions().into_iter().filter(|a| a.meta().targets.includes(platform)).collect(),
        monitors: monitors().into_iter().filter(|m| m.meta().targets.includes(platform)).collect(),
        policies: policies(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn macos_hosts_shared_antivirus_actions() {
        let mut mac = khandaq_core::PlatformInfo::detect();
        mac.family = khandaq_core::OsFamily::MacOS;
        mac.edition = khandaq_core::Edition::Workstation;
        let registry = super::collect(&mac);
        for id in ["av.settings.set", "av.iocs.update", "av.selftest"] {
            assert!(registry.actions.iter().any(|action| action.meta().id == id), "missing macOS action {id}");
        }
    }

    /// A check that ships without a framework mapping would show up as
    /// "maps to nothing" in the expert view. Add it to
    /// `khandaq_core::frameworks::MAPPINGS`.
    #[test]
    fn every_check_is_mapped_to_frameworks() {
        let unmapped: Vec<_> = checks()
            .iter()
            .map(|c| c.meta().id)
            .filter(|id| !id.starts_with("demo."))
            .filter(|id| khandaq_core::frameworks::mapping(id).is_none())
            .collect();
        assert!(unmapped.is_empty(), "checks without a frameworks entry: {unmapped:?}");
    }

    /// Every Windows check can be fixed, or guided to its fix, from the app:
    /// it has a tier and at least a place to open or a command to copy. Add
    /// the check to `khandaq_core::remedies`.
    #[test]
    fn every_windows_check_has_a_remedy() {
        let missing: Vec<_> = checks()
            .iter()
            .map(|c| c.meta())
            .filter(|m| !m.id.starts_with("demo.") && targets_windows(m.targets))
            .map(|m| m.id)
            .filter(|id| !khandaq_core::remedies::covers(id))
            .collect();
        assert!(missing.is_empty(), "Windows checks without a remedy: {missing:?}");
    }

    /// Same for every macOS check, from the macOS table.
    #[test]
    fn every_macos_check_has_a_remedy() {
        let mut mac = khandaq_core::PlatformInfo::detect();
        mac.family = khandaq_core::OsFamily::MacOS;
        mac.edition = khandaq_core::Edition::Workstation;
        let missing: Vec<_> = checks()
            .iter()
            .map(|c| c.meta())
            .filter(|m| !m.id.starts_with("demo.") && m.targets.includes(&mac))
            .map(|m| m.id)
            .filter(|id| !khandaq_core::remedies::covers_on(id, khandaq_core::OsFamily::MacOS))
            .collect();
        assert!(missing.is_empty(), "macOS checks without a remedy: {missing:?}");
    }

    fn strings(lang: &str) -> std::collections::HashMap<String, String> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../khandaq-app/ui/i18n").join(format!("{lang}.json"));
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    /// The app shows a check's title from `check.<id>`, or from
    /// `check.<id>.on_<family>` where that platform names the check differently
    /// (`checkTitle` in ui/js/model.js). Every check on every platform it runs on
    /// has its title there, the English one equal to the agent's own (the CLI,
    /// reports and SIEM keep using that), and Pashto and Dari have the same keys.
    #[test]
    fn every_check_title_has_a_key_in_every_language() {
        use khandaq_core::{Edition, OsFamily};
        let en = strings("en");
        let others = [("ps", strings("ps")), ("fa-AF", strings("fa-AF"))];
        let mut problems = Vec::new();
        let mut used = std::collections::BTreeSet::new();
        for c in checks() {
            let m = c.meta();
            if m.id.starts_with("demo.") {
                continue;
            }
            for (family, name) in [(OsFamily::Windows, "windows"), (OsFamily::Linux, "linux"), (OsFamily::MacOS, "macos")] {
                let mut p = khandaq_core::PlatformInfo::detect();
                p.family = family;
                let runs = [Edition::Workstation, Edition::Server].into_iter().any(|e| {
                    p.edition = e;
                    m.targets.includes(&p)
                });
                if !runs {
                    continue;
                }
                let own = format!("check.{}.on_{name}", m.id);
                let key = if en.contains_key(&own) { own } else { format!("check.{}", m.id) };
                match en.get(&key) {
                    None => problems.push(format!("{} ({name}): no {key} in en.json", m.id)),
                    Some(t) if t != m.title => {
                        problems.push(format!("{} ({name}): {key} is {t:?} in en.json, the check says {:?}", m.id, m.title))
                    }
                    Some(_) => {}
                }
                for (lang, strings) in &others {
                    if !strings.contains_key(&key) {
                        problems.push(format!("{} ({name}): no {key} in {lang}.json", m.id));
                    }
                }
                used.insert(key);
            }
        }
        let stale: Vec<_> = en.keys().filter(|k| k.starts_with("check.") && !used.contains(*k)).collect();
        assert!(used.len() > 180, "only {} title keys used", used.len());
        assert!(problems.is_empty(), "check titles:\n{}", problems.join("\n"));
        assert!(stale.is_empty(), "title keys of no check: {stale:?}");
    }

    fn targets_windows(t: khandaq_core::Targets) -> bool {
        let mut p = khandaq_core::PlatformInfo::detect();
        p.family = khandaq_core::OsFamily::Windows;
        [khandaq_core::Edition::Workstation, khandaq_core::Edition::Server].into_iter().any(|e| {
            p.edition = e;
            t.includes(&p)
        })
    }
}
