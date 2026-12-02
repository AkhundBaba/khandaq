//! The machine-wide privacy choices: `state/privacy.json`, made in the app
//! (first-run notice, Settings), with `[privacy]` in `agent.toml` winning.
//! They take effect through the switches in `khandaq_core::privacy`.
//!
//! Also what `agent.toml` and the antivirus settings say about each place the
//! agent connects to ([`apply_config`], [`connections`]).

use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use khandaq_core::privacy::connections::{self as conn, State};
use khandaq_core::privacy::{self, Connection, PrivacySettings};

use crate::config::{Config, PrivacyConfig};

const FILE: &str = "privacy.json";

#[derive(Debug, Default)]
pub struct PrivacyService {
    file: OnceLock<PathBuf>,
    config: OnceLock<PrivacyConfig>,
    local: Mutex<PrivacySettings>,
}

fn effective(local: &PrivacySettings, config: &PrivacyConfig) -> PrivacySettings {
    PrivacySettings {
        nvd_lookups: config.nvd_lookups.or(local.nvd_lookups),
        redact_identifiers: config.redact_identifiers.unwrap_or(local.redact_identifiers),
        nvd_managed: config.nvd_lookups.is_some(),
        redact_managed: config.redact_identifiers.is_some(),
    }
}

impl PrivacyService {
    /// Loads the saved choice and puts it in force.
    pub fn open(&self, dir: &Path, config: PrivacyConfig) {
        let file = dir.join(FILE);
        let saved = std::fs::read(&file).ok().and_then(|b| match serde_json::from_slice::<PrivacySettings>(&b) {
            Ok(s) => Some(s),
            Err(e) => {
                tracing::warn!(error = %e, "privacy.json is unreadable; nothing is sent and nothing redacted until it is set again");
                None
            }
        });
        *self.local.lock().unwrap_or_else(|e| e.into_inner()) = saved.unwrap_or_default();
        let _ = self.file.set(file);
        let _ = self.config.set(config);
        self.apply();
    }

    fn config(&self) -> PrivacyConfig {
        self.config.get().cloned().unwrap_or_default()
    }

    fn apply(&self) {
        let now = self.settings();
        privacy::set_nvd_lookups(now.nvd_lookups == Some(true));
        privacy::set_redact_identifiers(now.redact_identifiers);
    }

    pub fn settings(&self) -> PrivacySettings {
        effective(&self.local.lock().unwrap_or_else(|e| e.into_inner()), &self.config())
    }

    /// Saves the choice. Values `agent.toml` sets keep what it says on every read.
    pub fn set(&self, wanted: PrivacySettings) -> Result<PrivacySettings, String> {
        let local =
            PrivacySettings { nvd_lookups: wanted.nvd_lookups, redact_identifiers: wanted.redact_identifiers, ..Default::default() };
        if let Some(file) = self.file.get() {
            let tmp = file.with_extension("json.tmp");
            let bytes = serde_json::to_vec_pretty(&local).map_err(|e| e.to_string())?;
            std::fs::write(&tmp, bytes)
                .and_then(|()| std::fs::rename(&tmp, file))
                .map_err(|e| format!("cannot save {}: {e}", file.display()))?;
        }
        *self.local.lock().unwrap_or_else(|e| e.into_inner()) = local;
        self.apply();
        Ok(self.settings())
    }
}

/// Puts what `agent.toml` says about the update server, webhook and syslog
/// into the connection registry.
pub fn apply_config(config: &Config) {
    let on = |yes: bool| if yes { State::On } else { State::Off };
    let configured = |yes: bool| if yes { State::On } else { State::NotConfigured };
    conn::set_state(&conn::UPDATES, on(config.update.enabled || config.update.content));
    conn::set_state(&conn::WEBHOOK, configured(config.webhook.is_some()));
    conn::set_state(&conn::SYSLOG, configured(config.syslog.is_some()));
}

/// The connection registry with this machine's states; the antivirus
/// settings are read now, since they change without a restart.
pub fn connections() -> Vec<Connection> {
    with_av_settings(conn::connections(), &khandaq_av::config::AvConfig::load())
}

fn with_av_settings(mut list: Vec<Connection>, av: &khandaq_av::config::AvConfig) -> Vec<Connection> {
    for c in &mut list {
        if c.destination.id == conn::HASHLOOKUP.id {
            c.state = if av.known_good_online { State::On } else { State::Off };
        } else if c.destination.id == conn::YARA_FORGE.id && c.state == State::On && !av.auto_install_rules {
            c.state = State::OnRequest;
        }
    }
    list
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connection_states_follow_the_configuration() {
        let state = |list: &[Connection], id: &str| list.iter().find(|c| c.destination.id == id).unwrap().state;
        let config = Config::parse("[update]\nenabled = false\ncontent = false\n[webhook]\nurl = \"https://siem.local/hook\"\n").unwrap();
        apply_config(&config);
        let mut av = khandaq_av::config::AvConfig::default();
        let list = with_av_settings(conn::connections(), &av);
        assert_eq!(state(&list, "updates"), State::Off);
        assert_eq!(state(&list, "webhook"), State::On);
        assert_eq!(state(&list, "syslog"), State::NotConfigured);
        assert_eq!(state(&list, "hashlookup"), State::Off, "off by default");
        assert_eq!(state(&list, "yara_forge"), State::On);

        av.known_good_online = true;
        av.auto_install_rules = false;
        let list = with_av_settings(conn::connections(), &av);
        assert_eq!(state(&list, "hashlookup"), State::On);
        assert_eq!(state(&list, "yara_forge"), State::OnRequest);

        apply_config(&Config::default());
        let list = conn::connections();
        assert_eq!(state(&list, "updates"), State::On);
        assert_eq!(state(&list, "webhook"), State::NotConfigured);
        assert!(!crate::acl::requires_admin(&khandaq_core::ipc::Request::Connections));
    }

    #[test]
    fn agent_toml_wins_and_undecided_means_no() {
        let none = PrivacyConfig::default();
        assert_eq!(effective(&PrivacySettings::default(), &none).nvd_lookups, None);
        let yes = PrivacySettings { nvd_lookups: Some(true), ..Default::default() };
        let locked = PrivacyConfig { nvd_lookups: Some(false), ..Default::default() };
        let e = effective(&yes, &locked);
        assert_eq!((e.nvd_lookups, e.nvd_managed), (Some(false), true));
        assert!(!effective(&yes, &none).nvd_managed);
    }

    #[test]
    fn the_choice_survives_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let svc = PrivacyService::default();
        svc.open(dir.path(), PrivacyConfig::default());
        let saved = svc.set(PrivacySettings { nvd_lookups: Some(false), nvd_managed: true, ..Default::default() }).unwrap();
        assert_eq!(saved.nvd_lookups, Some(false));
        assert!(!saved.nvd_managed, "a reply field, never stored");
        let again = PrivacyService::default();
        again.open(dir.path(), PrivacyConfig::default());
        assert_eq!(again.settings().nvd_lookups, Some(false));
    }

    #[test]
    fn changing_it_needs_an_administrator() {
        use khandaq_core::ipc::Request;
        assert!(crate::acl::requires_admin(&Request::SetPrivacy { settings: PrivacySettings::default() }));
        assert!(!crate::acl::requires_admin(&Request::Privacy));
    }
}
