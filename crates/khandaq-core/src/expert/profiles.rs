//! Hardening profiles: Basic ⊂ Recommended ⊂ Strict.
//!
//! The catalogue is data. Each [`Setting`] is one well-understood value whose
//! undo is writing the old value back (or deleting it when it was absent):
//! a REG_DWORD under HKLM on Windows, a sysctl integer on Linux, a boolean
//! preference or a firewall switch (0 or 1) on macOS. Settings
//! whose undo is not that simple (LSA protection with its UEFI lock, removing
//! PowerShell 2.0, BitLocker, `unprivileged_bpf_disabled=1`, which the kernel
//! will not turn back off) are deliberately not here, and neither are
//! FileVault (a recovery key), SIP (Recovery only) or the per-user screen lock.
//!
//! The agent's `expert.profile.apply` and `expert.profile.rollback` actions
//! read and write these; the values written always come from this table or
//! from the agent's own journal of prior values, never from a client.

use khandaq_time::UtcTimestamp;
use serde::{Deserialize, Serialize};

use crate::platform::OsFamily;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Profile {
    Basic,
    Recommended,
    Strict,
}

impl Profile {
    pub const ALL: [Profile; 3] = [Profile::Basic, Profile::Recommended, Profile::Strict];

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.as_str() == s)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Profile::Basic => "basic",
            Profile::Recommended => "recommended",
            Profile::Strict => "strict",
        }
    }
}

/// Where a setting lives and how it is read and written. Every kind reads
/// its current state into a [`Prior`] and can write any `Prior` it read
/// back, so applying (write the desired state) and rollback (write the
/// journalled prior) are the same code for every kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Target {
    /// `HKEY_LOCAL_MACHINE\<key>`, REG_DWORD `<name>` (64-bit view).
    Registry { key: &'static str, name: &'static str },
    /// `HKEY_LOCAL_MACHINE\<key>`, REG_SZ `<name>` set to `value`.
    RegistrySz { key: &'static str, name: &'static str, value: &'static str },
    /// `HKEY_LOCAL_MACHINE\<key>` value `<name>` removed, whatever its type;
    /// the prior type and bytes are journalled.
    RegistryDelete { key: &'static str, name: &'static str },
    /// `HKEY_USERS\<user SID>\<key>`, REG_DWORD `<name>`. The SID is the
    /// item, checked to be a loaded user hive.
    UserRegistry { key: &'static str, name: &'static str },
    /// A Windows service by its (language-independent) service name. `value`
    /// is the start type (2 automatic, 3 manual, 4 disabled); the running
    /// state is `live` (1 running, 0 stopped). Applying stops it.
    Service { name: &'static str },
    /// A kernel or file-system driver service, by service name (the item,
    /// checked against the registry before anything is written). `stored` is
    /// the start type (0 boot ... 4 disabled). Only the start type changes: a
    /// loaded driver stays loaded until the next restart, and undo puts the
    /// old start type back.
    DriverService,
    /// A Windows optional feature by name; `value` 0 is disabled, 1 enabled.
    OptionalFeature { name: &'static str },
    /// A firewall profile (`Domain`, `Private`, `Public`): `stored` is
    /// Enabled (1 on, 0 off, 2 not configured), `live` the default inbound
    /// action (0 not configured, 2 allow, 4 block).
    FirewallProfile { profile: &'static str },
    /// The enabled inbound rules of a built-in firewall group, by its
    /// resource id (`@FirewallAPI.dll,-28752`). `stored` counts enabled
    /// rules; the prior keeps their rule names so undo re-enables only those.
    FirewallRuleGroup { group: &'static str },
    /// One inbound firewall rule by its rule name (the item), not its
    /// display name; `value` 0 is disabled.
    FirewallRule,
    /// A boolean Microsoft Defender preference (`Set-MpPreference -<name>`).
    MpPreference { name: &'static str },
    /// An integer Microsoft Defender preference with off / on / audit
    /// levels (`Set-MpPreference -<name> <0|1|2>`), e.g.
    /// `EnableControlledFolderAccess`, `EnableNetworkProtection`.
    MpPreferenceLevel { name: &'static str },
    /// One Defender exclusion (the item) in `ExclusionPath`,
    /// `ExclusionExtension` or `ExclusionProcess`; `stored` 1 when present.
    MpExclusion { list: &'static str },
    /// An advanced audit policy subcategory by GUID; `value` bit 1 is
    /// success, bit 2 failure.
    AuditPol { guid: &'static str },
    /// A local account by the last part of its SID (500 the built-in
    /// administrator, 501 the guest); `value` 1 enabled, 0 disabled.
    LocalAccount { rid: u32 },
    /// A saved Wi-Fi profile by name (the item); `value` 1 connects
    /// automatically, 0 manually.
    WifiProfile,
    /// A certificate in `LocalMachine\Root` by thumbprint (the item);
    /// `stored` 1 when present. The prior keeps the certificate (base64 DER),
    /// so undo puts the same certificate back.
    RootCertificate,
    /// The hosts file. `stored` counts entries other than localhost; the
    /// prior keeps the whole file so undo restores it byte for byte.
    HostsFile,
    /// REG_DWORD `<name>` in every direct subkey of `HKEY_LOCAL_MACHINE\<key>`,
    /// set to the setting's value. `stored` counts subkeys that differ; the
    /// prior lists them with their old values, so undo is per subkey.
    RegistryEachSubkey { key: &'static str, name: &'static str },
    /// `HKEY_LOCAL_MACHINE\<key>`, REG_DWORD `<name>`, changed only when it
    /// exists: a policy value that overrides a local one. Absent is satisfied.
    RegistryIfPresent { key: &'static str, name: &'static str },
    /// The value of `HKEY_LOCAL_MACHINE\<key>` named by the item, removed
    /// whatever its type; the prior type and bytes are journalled.
    RegistryDeleteItem { key: &'static str },
    /// `HKEY_USERS\<user SID>\<key>` value `<name>` removed, whatever its type.
    UserRegistryDelete { key: &'static str, name: &'static str },
    /// Several REG_DWORDs (`key`, `name`, value) in one user's hive, written
    /// as one unit. `stored` counts values that differ; the prior lists them.
    UserRegistryValues { values: &'static [(&'static str, &'static str, u32)] },
    /// Defender attack surface reduction rules by GUID. The setting's value
    /// is the wanted action (1 block, 2 audit); `stored` counts rules below
    /// it, and a rule is never lowered. The prior lists their old actions.
    MpAsrRules { ids: &'static [&'static str] },
    /// A saved Wi-Fi profile by name (the item), forgotten. `stored` 1 when
    /// present; the prior keeps its exported XML so undo adds it back.
    WifiProfileRemove,
    /// A local account's "password required" flag, by name (the item).
    AccountPasswordRequired,
    /// `/proc/sys/<key, dots as slashes>`, persisted in
    /// `/etc/sysctl.d/60-khandaq-<setting id>.conf`.
    Sysctl { key: &'static str },
    /// Boolean `<key>` in the preferences `<domain>` (a path without `.plist`),
    /// read and written with `defaults`.
    MacPreference { domain: &'static str, key: &'static str },
    /// A switch of the application firewall, through `socketfilterfw`: `global`,
    /// `stealth` or `block_all`.
    MacFirewall { key: &'static str },
    /// Gatekeeper's assessments (`spctl --status`); `value` 1 is on. macOS 15
    /// and later refuse to turn it off from the command line, so an undo back
    /// to "off" fails and the run stays undoable rather than lying.
    MacGatekeeper,
    /// A system launchd job by label, loaded from the plist at `plist` (under
    /// `/System/Library/LaunchDaemons/`); `value` 1 is loaded and enabled, 0
    /// disabled and booted out (`launchctl disable` + `bootout`). Undo is
    /// `launchctl enable` + `bootstrap system <plist>`.
    MacService { label: &'static str, plist: &'static str },
    /// The active Windows power plan; `value` 1 means the plan `guid` is
    /// active. The prior keeps the plan that was active (its GUID as
    /// text), so undo switches back to exactly that plan.
    PowerScheme { guid: &'static str },
    /// One folder (the item, an absolute path) kept out of the Windows
    /// Search index by a user scope rule; `stored` 1 while it is indexed.
    /// Undo removes that rule again.
    SearchScopeExclude,
}

impl Target {
    /// Kinds that act on one named thing chosen when planning (an
    /// exclusion, a Wi-Fi profile, a rule, a certificate, a user hive).
    pub const fn per_item(self) -> bool {
        matches!(
            self,
            Target::MpExclusion { .. }
                | Target::WifiProfile
                | Target::FirewallRule
                | Target::UserRegistry { .. }
                | Target::RootCertificate
                | Target::DriverService
                | Target::RegistryDeleteItem { .. }
                | Target::UserRegistryDelete { .. }
                | Target::UserRegistryValues { .. }
                | Target::WifiProfileRemove
                | Target::AccountPasswordRequired
                | Target::SearchScopeExclude
        )
    }
}

/// A pre-check the agent runs before planning and again before writing.
/// The fix is refused, with the reason, when it does not pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Guard {
    /// Another enabled local administrator exists besides the built-in one.
    OtherAdminEnabled,
    /// Nobody is signed in over Remote Desktop (the change would cut them off).
    NoRemoteSession,
    /// No LSA plug-in or driver failed the protected-process audit recently.
    LsaPluginsCompatible,
    /// The hardware and firmware can run virtualization-based security.
    VbsCapable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Setting {
    /// Stable id, e.g. `win.wdigest`. Persisted in the journal; never rename.
    pub id: &'static str,
    /// Plain English, used in plans and the audit log.
    pub title: &'static str,
    /// The lowest profile that includes it; `None` for settings that only
    /// fix a finding and are part of no profile.
    pub profile: Option<Profile>,
    pub family: OsFamily,
    pub target: Target,
    pub value: u32,
    /// The check whose finding this setting addresses, if one exists.
    pub check_id: Option<&'static str>,
    /// What might stop working; every Strict setting has one.
    pub compat: Option<&'static str>,
    /// Takes effect only after a restart.
    pub reboot: bool,
    /// Policy values (`HKLM\<key>`, `<name>`) whose presence means Group
    /// Policy or MDM controls this setting: "Fix all safe" leaves it alone,
    /// since a policy refresh would undo the change anyway.
    #[serde(skip)]
    pub policy: &'static [(&'static str, &'static str)],
    /// Part of "Fix all safe". False for settings that need a person's
    /// judgement (the built-in administrator, the hosts file, proxies).
    pub batch: bool,
    pub guard: Option<Guard>,
}

impl Setting {
    /// Fit for "Fix all safe" on `family`: no compatibility cost, no person's
    /// judgement, no pre-check, one fixed target. (Policy-managed settings
    /// are left out later, at planning time, since only the machine knows.)
    pub fn batch_safe(&self, family: OsFamily) -> bool {
        self.family == family && self.batch && self.compat.is_none() && self.guard.is_none() && !self.target.per_item()
    }

    /// Kept only so old journal rows can still be undone: in no profile,
    /// fixing no check, and refused by `fix.setting`.
    pub fn retired(&self) -> bool {
        self.profile.is_none() && self.check_id.is_none()
    }

    /// Where it lives, for plans and the audit log.
    pub fn location(&self) -> String {
        match self.target {
            Target::Registry { key, name } | Target::RegistrySz { key, name, .. } | Target::RegistryDelete { key, name } => {
                format!(r"HKLM\{key}\{name}")
            }
            Target::UserRegistry { key, name } | Target::UserRegistryDelete { key, name } => format!(r"HKU\<user>\{key}\{name}"),
            Target::RegistryEachSubkey { key, name } => format!(r"HKLM\{key}\*\{name}"),
            Target::RegistryIfPresent { key, name } => format!(r"HKLM\{key}\{name}"),
            Target::RegistryDeleteItem { key } => format!(r"HKLM\{key}\<item>"),
            Target::UserRegistryValues { values } => format!(r"HKU\<user>, {} values", values.len()),
            Target::MpAsrRules { ids } => format!("Defender ASR rules {} = {}", ids.join(","), asr_action_name(self.value)),
            Target::WifiProfileRemove => "saved Wi-Fi profile".into(),
            Target::AccountPasswordRequired => "local account password flag".into(),
            Target::Service { name } => format!("service {name}"),
            Target::DriverService => "driver service".into(),
            Target::OptionalFeature { name } => format!("optional feature {name}"),
            Target::FirewallProfile { profile } => format!("firewall profile {profile}"),
            Target::FirewallRuleGroup { group } => format!("firewall group {group}"),
            Target::FirewallRule => "firewall rule".into(),
            Target::MpPreference { name } | Target::MpPreferenceLevel { name } => format!("Defender {name}"),
            Target::MpExclusion { list } => format!("Defender {list}"),
            Target::AuditPol { guid } => format!("audit policy {guid}"),
            Target::LocalAccount { rid } => format!("local account *-{rid}"),
            Target::WifiProfile => "Wi-Fi profile".into(),
            Target::RootCertificate => r"Cert:\LocalMachine\Root".into(),
            Target::HostsFile => r"%SystemRoot%\System32\drivers\etc\hosts".into(),
            Target::Sysctl { key } => key.to_owned(),
            Target::MacPreference { domain, key } => format!("{domain}:{key}"),
            Target::MacFirewall { key } => format!("firewall:{key}"),
            Target::MacGatekeeper => "Gatekeeper".into(),
            Target::MacService { label, .. } => format!("launchd system/{label}"),
            Target::PowerScheme { .. } => "active power plan".into(),
            Target::SearchScopeExclude => "Windows Search index scope".into(),
        }
    }

    /// The state this setting wants, for `item` on per-item kinds.
    pub fn desired(&self, item: Option<&str>) -> Prior {
        let mut p = Prior { setting_id: self.id.into(), stored: Some(self.value), item: item.map(str::to_owned), ..Prior::default() };
        match self.target {
            Target::Sysctl { .. } => p.live = Some(self.value),
            Target::RegistrySz { value, .. } => (p.stored, p.text) = (None, Some(value.to_owned())),
            Target::RegistryDelete { .. }
            | Target::MpExclusion { .. }
            | Target::RootCertificate
            | Target::RegistryDeleteItem { .. }
            | Target::UserRegistryDelete { .. }
            | Target::WifiProfileRemove => p.stored = None,
            Target::RegistryEachSubkey { .. } | Target::UserRegistryValues { .. } | Target::MpAsrRules { .. } => p.stored = Some(0),
            Target::Service { .. } => p.live = Some(0),
            Target::FirewallProfile { .. } => p.live = Some(FW_BLOCK),
            _ => {}
        }
        p
    }

    /// Whether `now` (as read) already is what this setting wants.
    pub fn satisfied(&self, now: &Prior) -> bool {
        let effective = now.live.or(now.stored);
        match self.target {
            Target::Registry { .. } | Target::UserRegistry { .. } | Target::Sysctl { .. } => {
                effective == Some(self.value) && now.stored.is_none_or(|v| v == self.value)
            }
            // The check only objects to "Off"; unset and the stricter "RequireAdmin" are fine.
            Target::RegistrySz { name: "SmartScreenEnabled", .. } => !now.text.as_deref().is_some_and(|t| t.eq_ignore_ascii_case("off")),
            Target::RegistrySz { value, .. } => now.text.as_deref() == Some(value),
            // Windows keeps a "direct access" blob here on every stock machine.
            Target::RegistryDelete { name: "WinHttpSettings", .. } if now.text.as_deref().is_some_and(winhttp_is_direct) => true,
            Target::RegistryDelete { .. }
            | Target::MpExclusion { .. }
            | Target::RootCertificate
            | Target::RegistryDeleteItem { .. }
            | Target::UserRegistryDelete { .. }
            | Target::WifiProfileRemove => now.stored.is_none() && now.text.is_none(),
            Target::RegistryEachSubkey { .. } | Target::UserRegistryValues { .. } | Target::MpAsrRules { .. } => now.stored == Some(0),
            Target::RegistryIfPresent { .. } => now.stored.is_none_or(|v| v == self.value),
            Target::Service { .. } => now.stored.is_none() || (now.stored == Some(self.value) && now.live != Some(1)),
            // An inbound action left "not configured" means block.
            Target::FirewallProfile { .. } => now.stored == Some(1) && matches!(now.live, Some(0 | FW_BLOCK)),
            _ => now.stored == Some(self.value),
        }
    }

    /// One state in words, for the from → to of a plan.
    pub fn show(&self, p: &Prior) -> String {
        match self.target {
            Target::Registry { .. } | Target::UserRegistry { .. } | Target::Sysctl { .. } | Target::RegistryIfPresent { .. } => {
                p.live.or(p.stored).map_or_else(|| "not set".to_owned(), |v| v.to_string())
            }
            Target::RegistryEachSubkey { .. } | Target::UserRegistryValues { .. } | Target::MpAsrRules { .. } => {
                match p.stored.unwrap_or(0) {
                    0 => "all set".into(),
                    n => format!("{n} not set as wanted"),
                }
            }
            Target::RegistryDeleteItem { .. } | Target::UserRegistryDelete { .. } => {
                if p.stored.is_none() && p.text.is_none() { "not set" } else { "set" }.into()
            }
            Target::WifiProfileRemove => if p.stored.is_some() { "saved" } else { "forgotten" }.into(),
            Target::AccountPasswordRequired => on_off(p.stored, "password required", "password not required"),
            Target::RegistrySz { .. } => p.text.as_ref().map_or_else(|| "not set".into(), |t| format!("\"{t}\"")),
            Target::RegistryDelete { .. } => if p.stored.is_none() && p.text.is_none() { "not set" } else { "set" }.into(),
            Target::Service { .. } => {
                let start = match p.stored {
                    Some(2) => "automatic",
                    Some(3) => "manual",
                    Some(4) => "disabled",
                    Some(_) => "other start type",
                    None => return "not installed".into(),
                };
                format!("{start}, {}", if p.live == Some(1) { "running" } else { "stopped" })
            }
            Target::DriverService => match p.stored {
                Some(0) => "loads at boot".into(),
                Some(1) => "loads at system start".into(),
                Some(2) => "loads automatically".into(),
                Some(3) => "loads on demand".into(),
                Some(4) => "disabled".into(),
                _ => "not installed".into(),
            },
            Target::OptionalFeature { .. } | Target::FirewallRule | Target::LocalAccount { .. } => on_off(p.stored, "enabled", "disabled"),
            Target::FirewallProfile { .. } => {
                let on = match p.stored {
                    Some(1) => "on",
                    Some(0) => "off",
                    _ => "not configured",
                };
                let inbound = match p.live {
                    Some(2) => "allowed",
                    Some(0 | FW_BLOCK) => "blocked",
                    _ => "unknown",
                };
                format!("{on}, inbound {inbound}")
            }
            Target::FirewallRuleGroup { .. } => format!("{} inbound rule(s) enabled", p.stored.unwrap_or(0)),
            Target::MpPreference { name } => format!("{name} = {}", if p.stored == Some(0) { "$false" } else { "$true" }),
            Target::MpPreferenceLevel { name } => format!(
                "{name} = {}",
                match p.stored {
                    Some(0) => "off",
                    Some(1) => "on",
                    Some(2) => "audit only",
                    _ => "not set",
                }
            ),
            Target::MpExclusion { .. } => if p.stored.is_some() { "excluded" } else { "not excluded" }.into(),
            Target::AuditPol { .. } => match p.stored {
                Some(0) => "no auditing",
                Some(1) => "success",
                Some(2) => "failure",
                Some(3) => "success and failure",
                _ => "unknown",
            }
            .into(),
            Target::WifiProfile => on_off(p.stored, "connects automatically", "connects manually"),
            Target::RootCertificate => if p.stored.is_some() { "trusted" } else { "removed" }.into(),
            Target::HostsFile => match p.stored {
                Some(1) => "1 entry".into(),
                n => format!("{} entries", n.unwrap_or(0)),
            },
            Target::MacPreference { .. } | Target::MacFirewall { .. } | Target::MacGatekeeper => on_off(p.stored, "on", "off"),
            Target::MacService { .. } => on_off(p.stored, "on", "off"),
            Target::PowerScheme { .. } if p.stored == Some(1) => "Balanced plan active".into(),
            Target::PowerScheme { .. } => p.text.as_ref().map_or_else(|| "another plan active".into(), |g| format!("plan {g} active")),
            Target::SearchScopeExclude => on_off(p.stored, "indexed", "not indexed"),
        }
    }

    /// The exact change, for the preview: the registry write or the
    /// command the agent runs. `item` as for [`Setting::desired`].
    pub fn change(&self, item: Option<&str>) -> String {
        let item = item.unwrap_or("<item>");
        match self.target {
            Target::Registry { key, name } => format!(r#"reg add "HKLM\{key}" /v {name} /t REG_DWORD /d {} /f"#, self.value),
            Target::RegistrySz { key, name, value } => format!(r#"reg add "HKLM\{key}" /v "{name}" /t REG_SZ /d "{value}" /f"#),
            Target::RegistryDelete { key, name } => format!(r#"reg delete "HKLM\{key}" /v {name} /f"#),
            Target::UserRegistry { key, name } => format!(r#"reg add "HKU\{item}\{key}" /v {name} /t REG_DWORD /d {} /f"#, self.value),
            Target::RegistryEachSubkey { key, name } => {
                format!(
                    r"Get-ChildItem 'HKLM:\{key}' | ForEach-Object {{ Set-ItemProperty -Path $_.PSPath -Name {name} -Value {} -Type DWord }}",
                    self.value
                )
            }
            Target::RegistryIfPresent { key, name } => format!(r#"reg add "HKLM\{key}" /v {name} /t REG_DWORD /d {} /f"#, self.value),
            Target::RegistryDeleteItem { key } => format!(r#"reg delete "HKLM\{key}" /v "{item}" /f"#),
            Target::UserRegistryDelete { key, name } => format!(r#"reg delete "HKU\{item}\{key}" /v {name} /f"#),
            Target::UserRegistryValues { values } => values
                .iter()
                .map(|(key, name, v)| format!(r#"reg add "HKU\{item}\{key}" /v {name} /t REG_DWORD /d {v} /f"#))
                .collect::<Vec<_>>()
                .join("\n"),
            Target::MpAsrRules { ids } => format!(
                "Add-MpPreference -AttackSurfaceReductionRules_Ids {} -AttackSurfaceReductionRules_Actions {}",
                ids.join(", "),
                vec![asr_action_name(self.value); ids.len()].join(", ")
            ),
            Target::WifiProfileRemove => {
                format!(r#"netsh wlan export profile name="{item}" (backup); netsh wlan delete profile name="{item}""#)
            }
            Target::AccountPasswordRequired => format!(r#"net user "{item}" /passwordreq:yes"#),
            Target::Service { name } => format!("Stop-Service {name}; Set-Service {name} -StartupType Disabled"),
            Target::DriverService => format!("sc.exe config {item} start= disabled"),
            Target::OptionalFeature { name } if self.value == 0 => {
                format!("Disable-WindowsOptionalFeature -Online -FeatureName {name} -NoRestart")
            }
            Target::OptionalFeature { name } => format!("Enable-WindowsOptionalFeature -Online -FeatureName {name} -NoRestart"),
            Target::FirewallProfile { profile } => {
                format!("Set-NetFirewallProfile -Name {profile} -Enabled True -DefaultInboundAction Block")
            }
            Target::FirewallRuleGroup { group } => {
                format!("Get-NetFirewallRule -Group '{group}' -Direction Inbound -Enabled True | Disable-NetFirewallRule")
            }
            Target::FirewallRule => format!("Disable-NetFirewallRule -Name '{item}'"),
            Target::MpPreference { name } => format!("Set-MpPreference -{name} ${}", self.value != 0),
            Target::MpPreferenceLevel { name } => format!("Set-MpPreference -{name} {}", self.value),
            Target::MpExclusion { list } => format!("Remove-MpPreference -{list} '{item}'"),
            Target::AuditPol { guid } => format!(
                "auditpol /set /subcategory:{guid} /success:{} /failure:{}",
                if self.value & 1 != 0 { "enable" } else { "disable" },
                if self.value & 2 != 0 { "enable" } else { "disable" }
            ),
            Target::LocalAccount { rid } => format!("Get-LocalUser | Where-Object {{ $_.SID -like '*-{rid}' }} | Disable-LocalUser"),
            Target::WifiProfile => format!(r#"netsh wlan set profileparameter name="{item}" connectionmode=manual"#),
            Target::RootCertificate => {
                format!(r"Export-Certificate Cert:\LocalMachine\Root\{item} (backup); Remove-Item Cert:\LocalMachine\Root\{item}")
            }
            Target::HostsFile => "Copy the hosts file into the journal, then keep only its comments and localhost lines".into(),
            Target::Sysctl { key } => format!("sysctl -w {key}={}", self.value),
            Target::MacPreference { domain, key } => {
                format!("defaults write {domain} {key} -bool {}", self.value != 0)
            }
            Target::MacFirewall { key } => format!(
                "/usr/libexec/ApplicationFirewall/socketfilterfw --set{} {}",
                match key {
                    "global" => "globalstate",
                    "stealth" => "stealthmode",
                    _ => "blockall",
                },
                if self.value != 0 { "on" } else { "off" }
            ),
            Target::MacGatekeeper if self.value != 0 => "spctl --master-enable".into(),
            Target::MacGatekeeper => "spctl --master-disable".into(),
            Target::MacService { label, plist } if self.value != 0 => {
                format!("launchctl enable system/{label} && launchctl bootstrap system {plist}")
            }
            Target::MacService { label, .. } => format!("launchctl disable system/{label} && launchctl bootout system/{label}"),
            Target::PowerScheme { guid } => format!("powercfg /setactive {guid}"),
            Target::SearchScopeExclude => format!(
                r"Windows Search: add the exclusion rule file:///{}\ (ISearchCrawlScopeManager::AddUserScopeRule)",
                item.trim_end_matches('\\')
            ),
        }
    }
}

/// Windows' own Balanced power plan (`powercfg /list`); `khandaq-os`'s
/// `data/power.json` lists the same GUID (tested there).
pub const BALANCED_PLAN: &str = "381b4222-f694-41f0-9685-ff5bb260df2e";

/// `DefaultInboundAction` Block, as `Get-NetFirewallProfile` reports it.
pub const FW_BLOCK: u32 = 4;

/// The `Add-MpPreference` name of an ASR action code.
pub fn asr_action_name(code: u32) -> &'static str {
    match code {
        0 => "Disabled",
        1 => "Enabled",
        2 => "AuditMode",
        6 => "Warn",
        _ => "NotConfigured",
    }
}

/// Whether a journalled `WinHttpSettings` value (`<type>:<hex>`) is the
/// direct-access blob: REG_BINARY whose flags have no named proxy (bit 2)
/// and whose proxy-name length is zero. What `netsh winhttp reset proxy` leaves.
fn winhttp_is_direct(raw: &str) -> bool {
    let Some(hex) = raw.strip_prefix("3:") else { return false };
    if hex.len() < 32 || !hex.is_ascii() {
        return false;
    }
    let dword = |at: usize| u32::from_str_radix(&hex[at * 2..at * 2 + 8], 16).ok().map(u32::swap_bytes);
    dword(8).is_some_and(|flags| flags & 2 == 0) && dword(12) == Some(0)
}

fn on_off(v: Option<u32>, on: &str, off: &str) -> String {
    match v {
        Some(0) => off.into(),
        Some(_) => on.into(),
        None => "not present".into(),
    }
}

/// One setting's state before a run changed it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Prior {
    pub setting_id: String,
    /// The stored value (registry value, or our sysctl.d file); `None` when absent.
    pub stored: Option<u32>,
    /// The running value where it differs from the stored one (sysctl,
    /// a service's running state, a firewall profile's inbound action).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live: Option<u32>,
    /// What a per-item setting acted on (see [`Target::per_item`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item: Option<String>,
    /// State that is not a number: a REG_SZ value, a deleted registry value
    /// as `<type>:<hex bytes>`, rule names, a certificate, the hosts file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

/// A run as the agent journals it, for review and rollback: a profile, one
/// fix, or a "Fix all safe" batch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileRun {
    pub id: String,
    /// The profile applied; `None` for fix and batch runs.
    #[serde(default)]
    pub profile: Option<Profile>,
    /// What a fix or batch run did, in plain English.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    pub applied_at: UtcTimestamp,
    pub applied_by: String,
    pub priors: Vec<Prior>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rolled_back_at: Option<UtcTimestamp>,
    /// Set when a crash or restart cut the run off part-way: some settings
    /// may have changed and some not. Offer Undo.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interrupted_at: Option<UtcTimestamp>,
}

impl ProfileRun {
    /// "the recommended profile", or the run's title.
    pub fn describe(&self) -> String {
        match (self.profile, &self.title) {
            (Some(p), _) => format!("the {} profile", p.as_str()),
            (None, Some(t)) => t.clone(),
            (None, None) => "a fix".into(),
        }
    }
}

const fn base(
    id: &'static str,
    title: &'static str,
    profile: Option<Profile>,
    family: OsFamily,
    target: Target,
    value: u32,
    check_id: Option<&'static str>,
) -> Setting {
    // Per-item fixes need a person to pick the item: never batched.
    Setting {
        id,
        title,
        profile,
        family,
        target,
        value,
        check_id,
        compat: None,
        reboot: false,
        policy: &[],
        batch: !target.per_item(),
        guard: None,
    }
}

const fn reg(
    id: &'static str,
    title: &'static str,
    profile: Profile,
    key: &'static str,
    name: &'static str,
    value: u32,
    check_id: Option<&'static str>,
) -> Setting {
    base(id, title, Some(profile), OsFamily::Windows, Target::Registry { key, name }, value, check_id)
}

const fn sysctl(
    id: &'static str,
    title: &'static str,
    profile: Profile,
    key: &'static str,
    value: u32,
    check_id: Option<&'static str>,
) -> Setting {
    base(id, title, Some(profile), OsFamily::Linux, Target::Sysctl { key }, value, check_id)
}

/// A Windows setting that fixes one check and belongs to no profile.
const fn fix(id: &'static str, title: &'static str, check_id: &'static str, target: Target, value: u32) -> Setting {
    base(id, title, None, OsFamily::Windows, target, value, Some(check_id))
}

const fn mac_pref(
    id: &'static str,
    title: &'static str,
    profile: Profile,
    domain: &'static str,
    key: &'static str,
    value: u32,
    check_id: Option<&'static str>,
) -> Setting {
    base(id, title, Some(profile), OsFamily::MacOS, Target::MacPreference { domain, key }, value, check_id)
}

const fn mac_firewall(
    id: &'static str,
    title: &'static str,
    profile: Profile,
    key: &'static str,
    check_id: Option<&'static str>,
) -> Setting {
    base(id, title, Some(profile), OsFamily::MacOS, Target::MacFirewall { key }, 1, check_id)
}

const fn mac(
    id: &'static str,
    title: &'static str,
    profile: Option<Profile>,
    target: Target,
    value: u32,
    check_id: Option<&'static str>,
) -> Setting {
    base(id, title, profile, OsFamily::MacOS, target, value, check_id)
}

/// A setting a person decides on: never part of "Fix all safe".
const fn judged(mut s: Setting) -> Setting {
    s.batch = false;
    s
}

const fn compat(mut s: Setting, warning: &'static str) -> Setting {
    s.compat = Some(warning);
    s
}

const fn reboot(mut s: Setting) -> Setting {
    s.reboot = true;
    s
}

const fn policy(mut s: Setting, values: &'static [(&'static str, &'static str)]) -> Setting {
    s.policy = values;
    s
}

/// Needs a person's judgement: never part of "Fix all safe".
const fn single(mut s: Setting) -> Setting {
    s.batch = false;
    s
}

const fn guard(mut s: Setting, g: Guard) -> Setting {
    s.guard = Some(g);
    s.batch = false;
    s
}

use Profile::{Basic, Recommended, Strict};

const LSA: &str = r"SYSTEM\CurrentControlSet\Control\Lsa";
const EXPLORER_POLICY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer";
const LANMAN_SERVER: &str = r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters";
const SYSTEM_POLICY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
const MODULE_LOGGING: &str = r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging";
const TERMINAL_SERVER: &str = r"SYSTEM\CurrentControlSet\Control\Terminal Server";
const INTERNET_SETTINGS: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
const WINLOGON: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
/// Group Policy "Require a password when a computer wakes".
const WAKE_LOCK_POLICY: &str = r"SOFTWARE\Policies\Microsoft\Power\PowerSettings\0e796bdb-100d-47d6-a2d5-f7d2daa51f51";
const STORAGE_POLICY: &str = r"Software\Microsoft\Windows\CurrentVersion\StorageSense\Parameters\StoragePolicy";
const INSTALLER_POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows\Installer";
const TS_POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services";
const CREDENTIALS_DELEGATION: &str = r"SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation";
const EDGE_POLICY: &str = r"SOFTWARE\Policies\Microsoft\Edge";
const CHROME_POLICY: &str = r"SOFTWARE\Policies\Google\Chrome";
const ASR_POLICY: &[(&str, &str)] =
    &[(r"SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR", "ExploitGuard_ASR_Rules")];
/// The Office and PDF rules `os.asr.rules` asks for.
const ASR_OFFICE_RULES: &[&str] = &[
    "d4f940ab-401b-4efc-aadc-ad5f3c50688a",
    "3b576869-a4ec-4529-8536-b80a7769e899",
    "75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84",
    "7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c",
];
const ASR_WIN32_RULE: &[&str] = &["92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b"];
const ASR_BLOCK_COMPAT: &str =
    "Office add-ins and PDF tools that start programs or write executables stop working. Run in Audit mode first and check the log.";
/// Block macros from the internet, allow only signed macros, scan all macros.
const OFFICE_MACRO_VALUES: &[(&str, &str, u32)] = &[
    (r"Software\Policies\Microsoft\Office\16.0\word\Security", "blockcontentexecutionfrominternet", 1),
    (r"Software\Policies\Microsoft\Office\16.0\word\Security", "vbawarnings", 3),
    (r"Software\Policies\Microsoft\Office\16.0\excel\Security", "blockcontentexecutionfrominternet", 1),
    (r"Software\Policies\Microsoft\Office\16.0\excel\Security", "vbawarnings", 3),
    (r"Software\Policies\Microsoft\Office\16.0\powerpoint\Security", "blockcontentexecutionfrominternet", 1),
    (r"Software\Policies\Microsoft\Office\16.0\powerpoint\Security", "vbawarnings", 3),
    (r"Software\Policies\Microsoft\Office\16.0\access\Security", "blockcontentexecutionfrominternet", 1),
    (r"Software\Policies\Microsoft\Office\16.0\access\Security", "vbawarnings", 3),
    (r"Software\Policies\Microsoft\Office\16.0\visio\Security", "blockcontentexecutionfrominternet", 1),
    (r"Software\Policies\Microsoft\Office\16.0\visio\Security", "vbawarnings", 3),
    (r"Software\Policies\Microsoft\Office\16.0\common\security", "macroruntimescanscope", 2),
];
const TLS_COMPAT: &str =
    "Old devices, servers and apps that only speak TLS 1.0 or 1.1 (some printers, NAS boxes, old SQL Server) can no longer connect.";

/// Process Creation, in the Detailed Tracking category.
pub const AUDIT_PROCESS_CREATION: &str = "{0CCE922B-69AE-11D9-BED3-505054503030}";

const DEFENDER_RTP_POLICY: &[(&str, &str)] = &[
    (r"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection", "DisableRealtimeMonitoring"),
    (r"SOFTWARE\Policies\Microsoft\Windows Defender", "DisableAntiSpyware"),
    (r"SOFTWARE\Microsoft\PolicyManager\current\device\Defender", "AllowRealtimeMonitoring"),
];
const UAC_POLICY: &[(&str, &str)] = &[(
    r"SOFTWARE\Microsoft\PolicyManager\current\device\LocalPoliciesSecurityOptions",
    "UserAccountControl_BehaviorOfTheElevationPromptForAdministrators",
)];
const AUDIT_POLICY: &[(&str, &str)] = &[(LSA, "SCENoApplyLegacyAuditPolicy")];

const fn fw_profile(
    id: &'static str,
    title: &'static str,
    profile: &'static str,
    policy_key: &'static [(&'static str, &'static str)],
) -> Setting {
    policy(fix(id, title, "net.firewall.profiles", Target::FirewallProfile { profile }, 1), policy_key)
}

const FW_GROUP_COMPAT: &str = "Other computers can no longer use this feature on this one until its rules are turned back on.";

const fn fw_group(id: &'static str, title: &'static str, group: &'static str) -> Setting {
    compat(fix(id, title, "net.firewall.remote_rules", Target::FirewallRuleGroup { group }, 0), FW_GROUP_COMPAT)
}

const fn service(id: &'static str, title: &'static str, check_id: &'static str, name: &'static str) -> Setting {
    fix(id, title, check_id, Target::Service { name }, 4)
}

const fn feature(id: &'static str, title: &'static str, check_id: &'static str, name: &'static str) -> Setting {
    fix(id, title, check_id, Target::OptionalFeature { name }, 0)
}
const SOFTWARE_UPDATE: &str = "/Library/Preferences/com.apple.SoftwareUpdate";
const LOGIN_WINDOW: &str = "/Library/Preferences/com.apple.loginwindow";
const APP_STORE: &str = "/Library/Preferences/com.apple.commerce";
const SMB_SERVER: &str = "/Library/Preferences/SystemConfiguration/com.apple.smb.server";
/// launchd labels and plists of the sharing services (System Settings >
/// General > Sharing). Labels are the same in every language.
pub const MAC_SSHD: (&str, &str) = ("com.openssh.sshd", "/System/Library/LaunchDaemons/ssh.plist");
pub const MAC_SCREEN_SHARING: (&str, &str) = ("com.apple.screensharing", "/System/Library/LaunchDaemons/com.apple.screensharing.plist");
pub const MAC_SMBD: (&str, &str) = ("com.apple.smbd", "/System/Library/LaunchDaemons/com.apple.smbd.plist");
pub const MAC_AE_SERVER: (&str, &str) = ("com.apple.AEServer", "/System/Library/LaunchDaemons/com.apple.AEServer.plist");

pub static SETTINGS: &[Setting] = &[
    // Windows, Basic: no known compatibility cost.
    reg(
        "win.wdigest",
        "Do not keep WDigest passwords in memory",
        Basic,
        r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest",
        "UseLogonCredential",
        0,
        Some("os.hardening.wdigest"),
    ),
    reg(
        "win.autorun_drives",
        "Turn off AutoRun on every drive type",
        Basic,
        EXPLORER_POLICY,
        "NoDriveTypeAutoRun",
        255,
        Some("os.hardening.autorun"),
    ),
    reg("win.autorun_commands", "Do not run autorun commands", Basic, EXPLORER_POLICY, "NoAutorun", 1, Some("hw.usb.autoplay")),
    reboot(reg("win.uac", "Keep User Account Control on", Basic, SYSTEM_POLICY, "EnableLUA", 1, Some("os.hardening.uac"))),
    reg("win.blank_passwords", "Allow blank passwords only at the console", Basic, LSA, "LimitBlankPasswordUse", 1, None),
    reg(
        "win.smartscreen",
        "Turn on SmartScreen for downloaded programs",
        Basic,
        r"SOFTWARE\Policies\Microsoft\Windows\System",
        "EnableSmartScreen",
        1,
        Some("os.hardening.smartscreen"),
    ),
    // Windows, Recommended.
    reg(
        "win.llmnr",
        "Turn off LLMNR name resolution",
        Recommended,
        r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient",
        "EnableMulticast",
        0,
        Some("os.hardening.llmnr"),
    ),
    reg(
        "win.scriptblock_logging",
        "Log PowerShell script blocks",
        Recommended,
        r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging",
        "EnableScriptBlockLogging",
        1,
        Some("os.hardening.ps_scriptblock_logging"),
    ),
    reboot(reg("win.smb1_server", "Turn off the SMB 1.0 server", Recommended, LANMAN_SERVER, "SMB1", 0, Some("os.hardening.smb1"))),
    reg(
        "win.remote_assistance",
        "Turn off Remote Assistance requests",
        Recommended,
        r"SYSTEM\CurrentControlSet\Control\Remote Assistance",
        "fAllowToGetHelp",
        0,
        Some("net.remote.assistance"),
    ),
    reg(
        "win.pua",
        "Block potentially unwanted apps in Microsoft Defender",
        Recommended,
        r"SOFTWARE\Policies\Microsoft\Windows Defender",
        "PUAProtection",
        1,
        Some("os.defender.pua"),
    ),
    // Windows, Strict: each can break something.
    compat(
        reboot(base(
            "win.netbios_off",
            "Turn off NetBIOS over TCP/IP on every network adapter",
            Some(Strict),
            OsFamily::Windows,
            Target::RegistryEachSubkey { key: r"SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces", name: "NetbiosOptions" },
            2,
            Some("os.hardening.netbios"),
        )),
        "Computers and printers found only by NetBIOS name on the local network stop resolving unless a WINS server exists.",
    ),
    compat(
        reg("win.ntlmv2_only", "Send NTLMv2 only; refuse LM and NTLM", Strict, LSA, "LmCompatibilityLevel", 5, Some("os.dc.ntlmv1")),
        "Old NAS boxes, printers and apps that only speak LM or NTLMv1 can no longer sign in.",
    ),
    compat(
        reg(
            "win.smb_signing_server",
            "Require signing for file sharing (server)",
            Strict,
            LANMAN_SERVER,
            "RequireSecuritySignature",
            1,
            Some("os.dc.smb_signing"),
        ),
        "Old devices that cannot sign SMB traffic can no longer open this computer's shared folders; large copies may be slower.",
    ),
    compat(
        reg(
            "win.smb_signing_client",
            "Require signing for file sharing (client)",
            Strict,
            r"SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters",
            "RequireSecuritySignature",
            1,
            None,
        ),
        "Shares on old NAS boxes that cannot sign SMB traffic stop opening.",
    ),
    compat(
        reg(
            "win.usb_storage",
            "Block USB storage",
            Strict,
            r"SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices",
            "Deny_All",
            1,
            None,
        ),
        "USB drives, SD cards and phones in file-transfer mode stop opening for everyone on this computer.",
    ),
    // Windows fixes outside the profiles. Each fixes one check.
    // Microsoft Defender.
    policy(
        fix(
            "win.defender_realtime",
            "Turn on Microsoft Defender real-time protection",
            "os.defender.realtime",
            Target::MpPreference { name: "DisableRealtimeMonitoring" },
            0,
        ),
        DEFENDER_RTP_POLICY,
    ),
    // Controlled folder access can stop apps that save into Documents or Pictures until they are allowed.
    single(compat(
        fix(
            "win.defender_cfa",
            "Turn on Microsoft Defender controlled folder access (ransomware protection)",
            "os.defender.cfa",
            Target::MpPreferenceLevel { name: "EnableControlledFolderAccess" },
            1,
        ),
        "Apps Microsoft does not know cannot save into Documents, Pictures and other protected folders until you allow them in Windows Security.",
    )),
    fix(
        "win.defender_network_protection",
        "Turn on Microsoft Defender network protection",
        "os.defender.network_protection",
        Target::MpPreferenceLevel { name: "EnableNetworkProtection" },
        1,
    ),
    single(fix(
        "win.defender_exclusion_path",
        "Remove a Microsoft Defender folder or file exclusion",
        "os.defender.exclusions",
        Target::MpExclusion { list: "ExclusionPath" },
        0,
    )),
    single(fix(
        "win.defender_exclusion_extension",
        "Remove a Microsoft Defender file type exclusion",
        "os.defender.exclusions",
        Target::MpExclusion { list: "ExclusionExtension" },
        0,
    )),
    single(fix(
        "win.defender_exclusion_process",
        "Remove a Microsoft Defender process exclusion",
        "os.defender.exclusions",
        Target::MpExclusion { list: "ExclusionProcess" },
        0,
    )),
    // Firewall profiles and remote-access rule groups (resource ids, not names).
    fw_profile(
        "win.fw_domain",
        "Turn on the Domain firewall and block unsolicited inbound traffic",
        "Domain",
        &[(r"SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile", "EnableFirewall")],
    ),
    fw_profile(
        "win.fw_private",
        "Turn on the Private firewall and block unsolicited inbound traffic",
        "Private",
        &[(r"SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile", "EnableFirewall")],
    ),
    fw_profile(
        "win.fw_public",
        "Turn on the Public firewall and block unsolicited inbound traffic",
        "Public",
        &[(r"SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile", "EnableFirewall")],
    ),
    fw_group("win.fw_group_28502", "Turn off the File and Printer Sharing inbound rules", "@FirewallAPI.dll,-28502"),
    fw_group("win.fw_group_28602", "Turn off the File and Printer Sharing over SMBDirect inbound rules", "@FirewallAPI.dll,-28602"),
    fw_group("win.fw_group_28672", "Turn off the File and Printer Sharing (Restrictive) inbound rules", "@FirewallAPI.dll,-28672"),
    fw_group("win.fw_group_28752", "Turn off the Remote Desktop inbound rules", "@FirewallAPI.dll,-28752"),
    fw_group("win.fw_group_28782", "Turn off the Remote Desktop (WebSocket) inbound rules", "@FirewallAPI.dll,-28782"),
    fw_group("win.fw_group_29252", "Turn off the Remote Event Log Management inbound rules", "@FirewallAPI.dll,-29252"),
    fw_group("win.fw_group_29502", "Turn off the Remote Service Management inbound rules", "@FirewallAPI.dll,-29502"),
    fw_group("win.fw_group_30252", "Turn off the Windows Remote Management (Compatibility) inbound rules", "@FirewallAPI.dll,-30252"),
    fw_group("win.fw_group_30267", "Turn off the Windows Remote Management inbound rules", "@FirewallAPI.dll,-30267"),
    fw_group("win.fw_group_33002", "Turn off the Remote Assistance inbound rules", "@FirewallAPI.dll,-33002"),
    fw_group("win.fw_group_33252", "Turn off the Remote Scheduled Tasks Management inbound rules", "@FirewallAPI.dll,-33252"),
    fw_group("win.fw_group_34251", "Turn off the Windows Management Instrumentation (WMI) inbound rules", "@FirewallAPI.dll,-34251"),
    fw_group("win.fw_group_34501", "Turn off the Remote Volume Management inbound rules", "@FirewallAPI.dll,-34501"),
    fw_group("win.fw_group_36801", "Turn off the Remote Event Monitor inbound rules", "@FirewallAPI.dll,-36801"),
    compat(fix("win.fw_rule", "Turn off one inbound firewall rule", "net.firewall.remote_rules", Target::FirewallRule, 0), FW_GROUP_COMPAT),
    // Optional features.
    compat(
        reboot(feature("win.feature_smb1", "Remove the SMB 1.0 feature", "os.hardening.smb1", "SMB1Protocol")),
        "Very old NAS boxes and printers that only speak SMB 1.0 can no longer share files with this computer.",
    ),
    reboot(feature("win.feature_ps2", "Remove Windows PowerShell 2.0", "os.hardening.powershell_v2", "MicrosoftWindowsPowerShellV2Root")),
    reboot(feature("win.feature_ie11", "Remove Internet Explorer 11", "os.browser.ie11", "Internet-Explorer-Optional-amd64")),
    compat(
        reboot(feature("win.feature_netfx3", "Remove .NET Framework 3.5", "os.hardening.netfx3", "NetFx3")),
        "Old programs built for .NET 2.0 or 3.5 stop starting; turning it back on may need Windows Update.",
    ),
    // User Account Control.
    policy(
        fix(
            "win.uac_consent",
            "Ask administrators for consent on the secure desktop",
            "os.hardening.uac",
            Target::Registry { key: SYSTEM_POLICY, name: "ConsentPromptBehaviorAdmin" },
            5,
        ),
        UAC_POLICY,
    ),
    fix(
        "win.uac_secure_desktop",
        "Show elevation prompts on the secure desktop",
        "os.hardening.uac",
        Target::Registry { key: SYSTEM_POLICY, name: "PromptOnSecureDesktop" },
        1,
    ),
    // Drivers, logging and auditing.
    reboot(fix(
        "win.driver_blocklist",
        "Turn on the Microsoft vulnerable driver blocklist",
        "hw.driver.blocklist",
        Target::Registry { key: r"SYSTEM\CurrentControlSet\Control\CI\Config", name: "VulnerableDriverBlocklistEnable" },
        1,
    )),
    policy(
        fix(
            "win.audit_process_creation",
            "Audit process creation",
            "os.hardening.process_cmdline_audit",
            Target::AuditPol { guid: AUDIT_PROCESS_CREATION },
            1,
        ),
        AUDIT_POLICY,
    ),
    fix(
        "win.audit_cmdline",
        "Include command lines in process creation events",
        "os.hardening.process_cmdline_audit",
        Target::Registry {
            key: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit",
            name: "ProcessCreationIncludeCmdLine_Enabled",
        },
        1,
    ),
    fix(
        "win.ps_module_logging",
        "Log PowerShell module activity",
        "os.hardening.ps_module_logging",
        Target::Registry { key: MODULE_LOGGING, name: "EnableModuleLogging" },
        1,
    ),
    fix(
        "win.ps_module_names",
        "Log every PowerShell module",
        "os.hardening.ps_module_logging",
        Target::RegistrySz { key: r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames", name: "*", value: "*" },
        0,
    ),
    // Accounts, by SID.
    fix("win.guest", "Turn off the Guest account", "os.accounts.guest", Target::LocalAccount { rid: 501 }, 0),
    guard(
        fix(
            "win.builtin_admin",
            "Turn off the built-in Administrator account",
            "os.accounts.builtin_admin",
            Target::LocalAccount { rid: 500 },
            0,
        ),
        Guard::OtherAdminEnabled,
    ),
    // Identity.
    fix(
        "win.inactivity_lock",
        "Lock the screen after 15 minutes idle",
        "os.identity.screen_lock",
        Target::Registry { key: SYSTEM_POLICY, name: "InactivityTimeoutSecs" },
        900,
    ),
    fix(
        "win.wake_lock_ac",
        "Ask for sign-in after sleep (plugged in)",
        "os.identity.sleep_lock",
        Target::Registry { key: WAKE_LOCK_POLICY, name: "ACSettingIndex" },
        1,
    ),
    fix(
        "win.wake_lock_dc",
        "Ask for sign-in after sleep (on battery)",
        "os.identity.sleep_lock",
        Target::Registry { key: WAKE_LOCK_POLICY, name: "DCSettingIndex" },
        1,
    ),
    compat(
        single(fix(
            "win.autologon_off",
            "Turn off automatic sign-in",
            "os.identity.autologon",
            Target::RegistrySz { key: WINLOGON, name: "AutoAdminLogon", value: "0" },
            0,
        )),
        "A kiosk or display computer that signs in by itself will stop at the sign-in screen after a restart.",
    ),
    compat(
        fix(
            "win.cached_logons",
            "Cache at most 4 domain sign-ins",
            "os.identity.cached_logons",
            Target::RegistrySz { key: WINLOGON, name: "CachedLogonsCount", value: "4" },
            0,
        ),
        "Away from the office network, only the last 4 people who signed in can sign in again.",
    ),
    fix(
        "win.always_install_elevated",
        "Stop installers running as SYSTEM for everyone",
        "os.identity.always_install_elevated",
        Target::Registry { key: r"SOFTWARE\Policies\Microsoft\Windows\Installer", name: "AlwaysInstallElevated" },
        0,
    ),
    fix(
        "win.no_lm_hash",
        "Do not store LAN Manager password hashes",
        "os.identity.no_lm_hash",
        Target::Registry { key: LSA, name: "NoLMHash" },
        1,
    ),
    fix(
        "win.restrict_anonymous_sam",
        "Do not let anonymous users list accounts",
        "os.identity.restrict_anonymous",
        Target::Registry { key: LSA, name: "RestrictAnonymousSAM" },
        1,
    ),
    compat(
        fix(
            "win.restrict_anonymous",
            "Do not let anonymous users list accounts and shares",
            "os.identity.restrict_anonymous",
            Target::Registry { key: LSA, name: "RestrictAnonymous" },
            1,
        ),
        "Very old network tools that list shares without signing in stop seeing this computer's shares.",
    ),
    fix(
        "win.everyone_anonymous",
        "Do not treat anonymous users as Everyone",
        "os.identity.restrict_anonymous",
        Target::Registry { key: LSA, name: "EveryoneIncludesAnonymous" },
        0,
    ),
    fix(
        "win.recall_off",
        "Stop Windows Recall saving screen snapshots",
        "os.privacy.recall",
        Target::Registry { key: r"SOFTWARE\Policies\Microsoft\Windows\WindowsAI", name: "DisableAIDataAnalysis" },
        1,
    ),
    // Persistence.
    compat(
        single(fix(
            "win.appinit_off",
            "Stop loading AppInit_DLLs",
            "os.persistence.appinit_dlls",
            Target::Registry { key: r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows", name: "LoadAppInit_DLLs" },
            0,
        )),
        "Old software that relies on AppInit_DLLs (some screen readers, input tools and game overlays) stops working.",
    ),
    // Legacy protocols and code-signing checks.
    fix(
        "win.cert_padding",
        "Check Authenticode signature padding (64-bit)",
        "os.legacy.cert_padding",
        Target::RegistrySz { key: r"SOFTWARE\Microsoft\Cryptography\Wintrust\Config", name: "EnableCertPaddingCheck", value: "1" },
        0,
    ),
    fix(
        "win.cert_padding_wow",
        "Check Authenticode signature padding (32-bit)",
        "os.legacy.cert_padding",
        Target::RegistrySz {
            key: r"SOFTWARE\Wow6432Node\Microsoft\Cryptography\Wintrust\Config",
            name: "EnableCertPaddingCheck",
            value: "1",
        },
        0,
    ),
    compat(
        reboot(fix(
            "win.tls10_server",
            "Turn off TLS 1.0 for incoming connections",
            "os.legacy.schannel",
            Target::Registry {
                key: r"SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Server",
                name: "Enabled",
            },
            0,
        )),
        TLS_COMPAT,
    ),
    compat(
        reboot(fix(
            "win.tls10_client",
            "Turn off TLS 1.0 for outgoing connections",
            "os.legacy.schannel",
            Target::Registry {
                key: r"SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Client",
                name: "Enabled",
            },
            0,
        )),
        TLS_COMPAT,
    ),
    compat(
        reboot(fix(
            "win.tls11_server",
            "Turn off TLS 1.1 for incoming connections",
            "os.legacy.schannel",
            Target::Registry {
                key: r"SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.1\Server",
                name: "Enabled",
            },
            0,
        )),
        TLS_COMPAT,
    ),
    compat(
        reboot(fix(
            "win.tls11_client",
            "Turn off TLS 1.1 for outgoing connections",
            "os.legacy.schannel",
            Target::Registry {
                key: r"SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.1\Client",
                name: "Enabled",
            },
            0,
        )),
        TLS_COMPAT,
    ),
    reboot(fix(
        "win.rc4_off",
        "Turn off the RC4 cipher",
        "os.legacy.schannel",
        Target::Registry { key: r"SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Ciphers\RC4 128/128", name: "Enabled" },
        0,
    )),
    // Remote access.
    service("win.svc_telnet", "Stop and disable the Telnet server", "net.remote.services", "TlntSvr"),
    service("win.svc_remote_registry", "Stop and disable Remote Registry", "net.remote.services", "RemoteRegistry"),
    service("win.svc_snmp", "Stop and disable the SNMP service", "net.remote.services", "SNMP"),
    compat(
        service("win.svc_winrm", "Stop and disable Windows Remote Management", "net.remote.services", "WinRM"),
        "Remote PowerShell, Server Manager and management tools can no longer reach this computer.",
    ),
    compat(
        service("win.svc_sshd", "Stop and disable the OpenSSH server", "net.remote.services", "sshd"),
        "Nobody can sign in to this computer over SSH.",
    ),
    compat(
        service("win.svc_spooler", "Stop and disable the Print Spooler", "os.dc.print_spooler", "Spooler"),
        "Nothing can be printed from or through this computer.",
    ),
    guard(
        fix(
            "win.rdp_nla",
            "Require Network Level Authentication for Remote Desktop",
            "net.remote.rdp",
            Target::Registry { key: r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp", name: "UserAuthentication" },
            1,
        ),
        Guard::NoRemoteSession,
    ),
    compat(
        guard(
            fix(
                "win.rdp_off",
                "Turn off Remote Desktop",
                "net.remote.rdp",
                Target::Registry { key: TERMINAL_SERVER, name: "fDenyTSConnections" },
                1,
            ),
            Guard::NoRemoteSession,
        ),
        "Nobody can connect to this computer with Remote Desktop.",
    ),
    // Credential protection, guided: each has a pre-check.
    compat(
        reboot(guard(
            fix(
                "win.lsa_ppl",
                "Run LSA as a protected process",
                "os.hardening.lsa_protection",
                Target::Registry { key: LSA, name: "RunAsPPL" },
                2,
            ),
            Guard::LsaPluginsCompatible,
        )),
        "Unsigned LSA plug-ins (some smart card, VPN and password-filter software) stop loading.",
    ),
    compat(
        reboot(guard(
            fix(
                "win.hvci",
                "Turn on memory integrity (HVCI)",
                "hw.vbs.hvci",
                Target::Registry {
                    key: r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity",
                    name: "Enabled",
                },
                1,
            ),
            Guard::VbsCapable,
        )),
        "Drivers that are not compatible with memory integrity stop loading; Windows Security lists them.",
    ),
    // A listed vulnerable driver: stop it loading at the next start; undo restores the start type.
    reboot(single(fix(
        "win.driver_service_off",
        "Disable a vulnerable driver's service",
        "sw.drivers.vulnerable",
        Target::DriverService,
        4,
    ))),
    // Network.
    single(fix("win.wifi_manual", "Stop joining an open Wi-Fi network automatically", "net.wifi.open_profiles", Target::WifiProfile, 0)),
    compat(
        single(fix(
            "win.winhttp_proxy",
            "Remove the WinHTTP proxy",
            "net.proxy.settings",
            Target::RegistryDelete {
                key: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Connections",
                name: "WinHttpSettings",
            },
            0,
        )),
        "Services that need your organisation's proxy to reach the internet stop connecting.",
    ),
    compat(
        single(fix(
            "win.user_proxy",
            "Turn off a user's proxy",
            "net.proxy.settings",
            Target::UserRegistry { key: INTERNET_SETTINGS, name: "ProxyEnable" },
            0,
        )),
        "Apps that need your organisation's proxy to reach the internet stop connecting for this user.",
    ),
    single(fix("win.hosts", "Reset the hosts file (a copy is kept for undo)", "net.hosts.redirects", Target::HostsFile, 0)),
    single(fix(
        "win.root_cert",
        "Remove a trusted root certificate (a copy is kept for undo)",
        "net.certs.roots",
        Target::RootCertificate,
        0,
    )),
    // Partial clears: the other value each check also reads.
    compat(
        single(fix(
            "win.appinit_off_wow",
            "Stop loading AppInit_DLLs in 32-bit programs",
            "os.persistence.appinit_dlls",
            Target::Registry { key: r"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows", name: "LoadAppInit_DLLs" },
            0,
        )),
        "Old software that relies on AppInit_DLLs (some screen readers, input tools and game overlays) stops working.",
    ),
    fix(
        "win.smartscreen_explorer",
        "Turn on SmartScreen in File Explorer",
        "os.hardening.smartscreen",
        Target::RegistrySz { key: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer", name: "SmartScreenEnabled", value: "Warn" },
        0,
    ),
    // Drive and power health: Windows' own switches, each undone to the prior value.
    fix(
        "win.trim",
        "Turn TRIM back on for SSDs",
        "hw.disk.trim",
        Target::Registry { key: r"SYSTEM\CurrentControlSet\Control\FileSystem", name: "DisableDeleteNotification" },
        0,
    ),
    fix(
        "win.trim_refs",
        "Turn TRIM back on for SSDs with ReFS (Dev Drives)",
        "hw.disk.trim",
        Target::Registry { key: r"SYSTEM\CurrentControlSet\Control\FileSystem", name: "RefsDisableDeleteNotification" },
        0,
    ),
    compat(
        single(fix(
            "win.power_balanced",
            "Switch to Windows' Balanced power plan",
            "os.power.plan",
            Target::PowerScheme { guid: BALANCED_PLAN },
            1,
        )),
        "The computer leaves its power-saving plan. On battery, Windows' battery saver still turns on by itself when the battery runs low.",
    ),
    single(fix("win.search_exclude", "Stop Windows Search indexing this folder", "os.search.dev_folders", Target::SearchScopeExclude, 0)),
    // Windows' own cleanup, per user; Al-Khandaq itself deletes nothing.
    compat(
        single(fix(
            "win.storage_sense",
            "Turn on Storage Sense for this user",
            "os.storage.auto_cleanup",
            Target::UserRegistry { key: STORAGE_POLICY, name: "01" },
            1,
        )),
        "Windows then deletes temporary files and Recycle Bin items older than 30 days by itself; Downloads are left alone unless you change that in Settings > System > Storage.",
    ),
    single(fix(
        "win.always_install_elevated_user",
        "Stop installers running as SYSTEM for this user",
        "os.identity.always_install_elevated",
        Target::UserRegistry { key: INSTALLER_POLICY, name: "AlwaysInstallElevated" },
        0,
    )),
    compat(
        single(fix(
            "win.autologon_password",
            "Delete the readable sign-in password from the registry",
            "os.identity.autologon",
            Target::RegistryDelete { key: WINLOGON, name: "DefaultPassword" },
            0,
        )),
        "A computer that signs in by itself stops doing so. A copy of the password stays in Al-Khandaq's protected undo journal so Undo can restore it.",
    ),
    compat(
        guard(
            policy(
                fix(
                    "win.rdp_off_policy",
                    "Make Group Policy keep Remote Desktop off",
                    "net.remote.rdp",
                    Target::RegistryIfPresent { key: TS_POLICY, name: "fDenyTSConnections" },
                    1,
                ),
                &[(TS_POLICY, "fDenyTSConnections")],
            ),
            Guard::NoRemoteSession,
        ),
        "Nobody can connect to this computer with Remote Desktop.",
    ),
    guard(
        policy(
            fix(
                "win.rdp_nla_policy",
                "Make Group Policy require Network Level Authentication",
                "net.remote.rdp",
                Target::RegistryIfPresent { key: TS_POLICY, name: "UserAuthentication" },
                1,
            ),
            &[(TS_POLICY, "UserAuthentication")],
        ),
        Guard::NoRemoteSession,
    ),
    policy(
        fix(
            "win.remote_assistance_policy",
            "Make Group Policy keep Remote Assistance off",
            "net.remote.assistance",
            Target::RegistryIfPresent { key: TS_POLICY, name: "fAllowToGetHelp" },
            0,
        ),
        &[(TS_POLICY, "fAllowToGetHelp")],
    ),
    // Findings that had no automated fix.
    compat(
        fix(
            "win.ps_transcription",
            "Save a transcript of every PowerShell session",
            "os.hardening.ps_transcription",
            Target::Registry { key: r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription", name: "EnableTranscripting" },
            1,
        ),
        "Transcripts go to each user's Documents folder and can contain anything typed into PowerShell, passwords included.",
    ),
    fix(
        "win.rcg_on",
        "Restrict credential delegation for Remote Desktop",
        "os.hardening.remote_credential_guard",
        Target::Registry { key: CREDENTIALS_DELEGATION, name: "RestrictedRemoteAdministration" },
        1,
    ),
    compat(
        fix(
            "win.rcg_type",
            "Use Remote Credential Guard, or Restricted Admin as a fallback",
            "os.hardening.remote_credential_guard",
            Target::Registry { key: CREDENTIALS_DELEGATION, name: "RestrictedRemoteAdministrationType" },
            3,
        ),
        "Remote Desktop connections to servers that support neither mode are refused.",
    ),
    compat(
        fix(
            "win.ldap_signing",
            "Require LDAP signing on this domain controller",
            "os.dc.ldap_signing",
            Target::Registry { key: r"SYSTEM\CurrentControlSet\Services\NTDS\Parameters", name: "LDAPServerIntegrity" },
            2,
        ),
        "Applications and devices that bind to LDAP without signing can no longer sign in. Check event 2889 for them first.",
    ),
    reboot(fix(
        "win.sehop",
        "Turn on SEHOP exploit protection",
        "os.hardening.exploit_protection",
        Target::Registry { key: r"SYSTEM\CurrentControlSet\Control\Session Manager\kernel", name: "DisableExceptionChainValidation" },
        0,
    )),
    fix(
        "win.ie11_policy",
        "Disable Internet Explorer 11 as a standalone browser",
        "os.browser.ie11",
        Target::Registry { key: r"SOFTWARE\Policies\Microsoft\Internet Explorer\Main", name: "NotifyDisableIEOptions" },
        1,
    ),
    // ASR rules: Audit first; Block is the second, separate step.
    policy(
        fix(
            "win.asr_office_audit",
            "Audit Office and PDF attack surface reduction rules",
            "os.asr.rules",
            Target::MpAsrRules { ids: ASR_OFFICE_RULES },
            2,
        ),
        ASR_POLICY,
    ),
    policy(
        compat(
            fix(
                "win.asr_office_block",
                "Block with the Office and PDF attack surface reduction rules",
                "os.asr.rules",
                Target::MpAsrRules { ids: ASR_OFFICE_RULES },
                1,
            ),
            ASR_BLOCK_COMPAT,
        ),
        ASR_POLICY,
    ),
    policy(
        fix(
            "win.asr_win32_audit",
            "Audit Win32 API calls from Office macros",
            "os.office.macro_win32_api",
            Target::MpAsrRules { ids: ASR_WIN32_RULE },
            2,
        ),
        ASR_POLICY,
    ),
    policy(
        compat(
            fix(
                "win.asr_win32_block",
                "Block Win32 API calls from Office macros",
                "os.office.macro_win32_api",
                Target::MpAsrRules { ids: ASR_WIN32_RULE },
                1,
            ),
            ASR_BLOCK_COMPAT,
        ),
        ASR_POLICY,
    ),
    compat(
        single(fix(
            "win.office_macros",
            "Block internet and unsigned macros in Office for this user",
            "os.office.macros",
            Target::UserRegistryValues { values: OFFICE_MACRO_VALUES },
            0,
        )),
        "Macros that are not digitally signed stop running in Word, Excel, PowerPoint, Access and Visio for this user.",
    ),
    compat(
        single(fix(
            "win.user_pac",
            "Remove a user's proxy setup script",
            "net.proxy.settings",
            Target::UserRegistryDelete { key: INTERNET_SETTINGS, name: "AutoConfigURL" },
            0,
        )),
        "Apps that need your organisation's proxy script to reach the internet stop connecting for this user.",
    ),
    // Without the variable Ollama listens on 127.0.0.1:11434 again (`net.ai.env`).
    compat(
        single(fix(
            "win.ai_ollama_host",
            "Keep Ollama on this computer only",
            "net.ai.env",
            Target::UserRegistryDelete { key: "Environment", name: "OLLAMA_HOST" },
            0,
        )),
        "Ollama goes back to listening on this computer only (127.0.0.1:11434) the next time it starts; other devices that used it lose access.",
    ),
    compat(
        single(fix(
            "win.account_password_required",
            "Require a password for this account",
            "os.accounts.no_password",
            Target::AccountPasswordRequired,
            1,
        )),
        "If the account has no password yet, set one: Windows may refuse it at the next change until it has one.",
    ),
    compat(
        single(fix(
            "win.hidden_account_show",
            "Show a hidden account on the sign-in screen",
            "os.identity.hidden_accounts",
            Target::RegistryDeleteItem { key: r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList" },
            0,
        )),
        "The account appears on the sign-in screen for anyone at this computer.",
    ),
    fix(
        "win.edge_smartscreen",
        "Enforce SmartScreen in Microsoft Edge",
        "os.browser.policy",
        Target::Registry { key: EDGE_POLICY, name: "SmartScreenEnabled" },
        1,
    ),
    compat(
        fix(
            "win.edge_no_override",
            "Stop users clicking through SmartScreen warnings for sites in Edge",
            "os.browser.policy",
            Target::Registry { key: EDGE_POLICY, name: "PreventSmartScreenPromptOverride" },
            1,
        ),
        "Nobody can continue to a site SmartScreen warns about, even a safe one flagged by mistake.",
    ),
    compat(
        fix(
            "win.edge_no_override_files",
            "Stop users clicking through SmartScreen warnings for downloads in Edge",
            "os.browser.policy",
            Target::Registry { key: EDGE_POLICY, name: "PreventSmartScreenPromptOverrideForFiles" },
            1,
        ),
        "Nobody can keep a download SmartScreen warns about, even a safe one flagged by mistake.",
    ),
    fix(
        "win.chrome_safe_browsing",
        "Enforce Safe Browsing in Google Chrome",
        "os.browser.policy",
        Target::Registry { key: CHROME_POLICY, name: "SafeBrowsingProtectionLevel" },
        1,
    ),
    compat(
        fix(
            "win.chrome_no_override",
            "Stop users clicking through Safe Browsing warnings in Chrome",
            "os.browser.policy",
            Target::Registry { key: CHROME_POLICY, name: "DisableSafeBrowsingProceedAnyway" },
            1,
        ),
        "Nobody can continue to a site Safe Browsing warns about, even a safe one flagged by mistake.",
    ),
    compat(
        single(fix(
            "win.wifi_forget",
            "Forget an open or WEP Wi-Fi network (a copy is kept for undo)",
            "net.wifi.open_profiles",
            Target::WifiProfileRemove,
            0,
        )),
        "This computer stops knowing the network; you have to join it again by hand.",
    ),
    // Retired: did not change what its check reads. Kept so old journal rows can be undone.
    judged(base(
        "win.netbios_pnode",
        "Stop NetBIOS name broadcasts (P-node)",
        None,
        OsFamily::Windows,
        Target::Registry { key: r"SYSTEM\CurrentControlSet\Services\NetBT\Parameters", name: "NodeType" },
        2,
        None,
    )),
    // Linux, Basic.
    sysctl("linux.aslr", "Full address space layout randomisation", Basic, "kernel.randomize_va_space", 2, None),
    sysctl("linux.protected_symlinks", "Protect symbolic links in shared folders", Basic, "fs.protected_symlinks", 1, None),
    sysctl("linux.protected_hardlinks", "Protect hard links in shared folders", Basic, "fs.protected_hardlinks", 1, None),
    sysctl(
        "linux.accept_redirects",
        "Ignore ICMP redirects (IPv4)",
        Basic,
        "net.ipv4.conf.all.accept_redirects",
        0,
        Some("os.hardening.sysctl"),
    ),
    sysctl(
        "linux.accept_redirects6",
        "Ignore ICMP redirects (IPv6)",
        Basic,
        "net.ipv6.conf.all.accept_redirects",
        0,
        Some("os.hardening.sysctl"),
    ),
    sysctl("linux.send_redirects", "Do not send ICMP redirects", Basic, "net.ipv4.conf.all.send_redirects", 0, Some("os.hardening.sysctl")),
    // Linux, Recommended.
    sysctl("linux.kptr_restrict", "Hide kernel addresses from users", Recommended, "kernel.kptr_restrict", 1, None),
    sysctl("linux.dmesg_restrict", "Restrict the kernel log to administrators", Recommended, "kernel.dmesg_restrict", 1, None),
    sysctl("linux.syncookies", "Turn on TCP SYN cookies", Recommended, "net.ipv4.tcp_syncookies", 1, None),
    sysctl("linux.source_route", "Refuse source-routed packets", Recommended, "net.ipv4.conf.all.accept_source_route", 0, None),
    // Linux, Strict.
    compat(
        sysctl(
            "linux.ptrace",
            "Allow debugging other programs only for administrators",
            Strict,
            "kernel.yama.ptrace_scope",
            2,
            Some("os.hardening.yama"),
        ),
        "Debuggers (gdb, strace) and some crash reporters stop working for normal users.",
    ),
    compat(
        sysctl("linux.ip_forward", "Do not route packets between networks", Strict, "net.ipv4.ip_forward", 0, Some("os.hardening.sysctl")),
        "Docker, LXD, virtual machines with NAT, VPN servers and Wi-Fi hotspots lose their network.",
    ),
    compat(
        sysctl("linux.rp_filter", "Drop packets with spoofed source addresses", Strict, "net.ipv4.conf.all.rp_filter", 1, None),
        "Machines with several network connections and asymmetric routes can lose traffic.",
    ),
    // Linux, fix-only.
    base(
        "linux.suid_dumpable",
        "Never write core dumps of privileged programs",
        None,
        OsFamily::Linux,
        Target::Sysctl { key: "fs.suid_dumpable" },
        0,
        Some("os.hardening.core_dumps"),
    ),
    // macOS, Basic.
    mac_firewall("mac.firewall", "Turn on the macOS firewall", Basic, "global", Some("net.firewall.profiles")),
    mac_pref("mac.guest", "Turn off the Guest account", Basic, LOGIN_WINDOW, "GuestEnabled", 0, Some("os.accounts.guest")),
    mac_pref(
        "mac.update_check",
        "Check for macOS updates automatically",
        Basic,
        SOFTWARE_UPDATE,
        "AutomaticCheckEnabled",
        1,
        Some("os.update.auto_updates"),
    ),
    mac_pref(
        "mac.security_responses",
        "Install Security Responses and system files",
        Basic,
        SOFTWARE_UPDATE,
        "CriticalUpdateInstall",
        1,
        Some("os.update.auto_updates"),
    ),
    mac_pref(
        "mac.config_data",
        "Install XProtect and other security data files automatically",
        Basic,
        SOFTWARE_UPDATE,
        "ConfigDataInstall",
        1,
        Some("os.hardening.xprotect"),
    ),
    mac(
        "mac.gatekeeper",
        "Allow only apps from the App Store and identified developers (Gatekeeper)",
        Some(Basic),
        Target::MacGatekeeper,
        1,
        Some("os.hardening.gatekeeper"),
    ),
    mac_pref("mac.smb_guest", "Do not let guests open shared folders", Basic, SMB_SERVER, "AllowGuestAccess", 0, Some("os.accounts.guest")),
    // macOS, Recommended.
    mac_pref(
        "mac.update_download",
        "Download macOS updates automatically",
        Recommended,
        SOFTWARE_UPDATE,
        "AutomaticDownload",
        1,
        Some("os.update.auto_updates"),
    ),
    mac_pref(
        "mac.update_install",
        "Install macOS updates automatically (restarts when needed)",
        Recommended,
        SOFTWARE_UPDATE,
        "AutomaticallyInstallMacOSUpdates",
        1,
        Some("os.update.auto_updates"),
    ),
    mac_firewall(
        "mac.firewall_stealth",
        "Do not answer network probes (stealth mode)",
        Recommended,
        "stealth",
        Some("net.firewall.profiles"),
    ),
    mac_pref(
        "mac.app_updates",
        "Install App Store app updates automatically",
        Recommended,
        APP_STORE,
        "AutoUpdate",
        1,
        Some("os.update.auto_updates"),
    ),
    // macOS, fix-only: sharing services someone turned on on purpose, so a
    // person decides on each (never "Fix all safe").
    judged(mac(
        "mac.remote_login",
        "Turn off Remote Login (SSH)",
        None,
        Target::MacService { label: MAC_SSHD.0, plist: MAC_SSHD.1 },
        0,
        Some("net.remote.ssh"),
    )),
    judged(mac(
        "mac.screen_sharing",
        "Turn off Screen Sharing",
        None,
        Target::MacService { label: MAC_SCREEN_SHARING.0, plist: MAC_SCREEN_SHARING.1 },
        0,
        Some("net.remote.services"),
    )),
    judged(mac(
        "mac.file_sharing",
        "Turn off File Sharing (SMB)",
        None,
        Target::MacService { label: MAC_SMBD.0, plist: MAC_SMBD.1 },
        0,
        Some("net.remote.services"),
    )),
    judged(mac(
        "mac.remote_apple_events",
        "Turn off Remote Apple Events",
        None,
        Target::MacService { label: MAC_AE_SERVER.0, plist: MAC_AE_SERVER.1 },
        0,
        Some("net.remote.services"),
    )),
    // macOS, Strict.
    compat(
        mac_firewall("mac.firewall_block_all", "Block all incoming connections", Strict, "block_all", Some("net.firewall.profiles")),
        "File, screen and media sharing stop working, and so can AirDrop and AirPlay to this Mac.",
    ),
];

pub fn setting(id: &str) -> Option<&'static Setting> {
    SETTINGS.iter().find(|s| s.id == id)
}

/// Settings that only clear their finding together. Fixing the first alone
/// leaves the finding; `fix.setting` with a `group` argument, or on a setting
/// that is already done, plans every member still undone as one run.
const GROUPS: &[&[&str]] = &[
    &["win.uac", "win.uac_consent", "win.uac_secure_desktop"],
    &["win.rc4_off", "win.tls10_server", "win.tls10_client", "win.tls11_server", "win.tls11_client"],
    &["win.restrict_anonymous_sam", "win.everyone_anonymous", "win.restrict_anonymous"],
    &["win.wake_lock_ac", "win.wake_lock_dc"],
    &["win.ps_module_logging", "win.ps_module_names"],
    &["win.audit_process_creation", "win.audit_cmdline"],
    &["win.cert_padding", "win.cert_padding_wow"],
    &["win.appinit_off", "win.appinit_off_wow"],
    &["win.smartscreen", "win.smartscreen_explorer"],
    &["win.autologon_off", "win.autologon_password"],
    &["win.rdp_off", "win.rdp_off_policy"],
    &["win.rdp_nla", "win.rdp_nla_policy"],
    &["win.remote_assistance", "win.remote_assistance_policy"],
    &["win.rcg_on", "win.rcg_type"],
    &["win.edge_smartscreen", "win.edge_no_override", "win.edge_no_override_files"],
    &["win.chrome_safe_browsing", "win.chrome_no_override"],
];

/// The settings that must be applied with `id` for its finding to clear.
pub fn group_of(id: &str) -> Option<&'static [&'static str]> {
    GROUPS.iter().copied().find(|g| g.contains(&id))
}

/// Every setting `profile` includes on `family`, lower profiles' too.
pub fn settings(profile: Profile, family: OsFamily) -> impl Iterator<Item = &'static Setting> {
    SETTINGS.iter().filter(move |s| s.family == family && s.profile.is_some_and(|p| p <= profile))
}

/// The settings that fix `check_id`'s finding.
pub fn for_check(check_id: &str) -> impl Iterator<Item = &'static Setting> {
    SETTINGS.iter().filter(move |s| s.check_id == Some(check_id))
}

#[derive(Debug, Clone, Serialize)]
pub struct ProfileSummary {
    pub profile: Profile,
    pub settings: Vec<&'static Setting>,
}

pub fn summaries(family: OsFamily) -> Vec<ProfileSummary> {
    Profile::ALL.into_iter().map(|profile| ProfileSummary { profile, settings: settings(profile, family).collect() }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn catalogue_is_well_formed() {
        let mut ids = HashSet::new();
        let mut targets = HashSet::new();
        for s in SETTINGS {
            assert!(ids.insert(s.id), "{} twice", s.id);
            if !s.target.per_item() {
                assert!(targets.insert(s.location()), "{} targets the same value as another setting", s.id);
            }
            match (s.family, s.target) {
                (OsFamily::Linux, Target::Sysctl { key }) => {
                    assert!(s.id.starts_with("linux."));
                    assert!(key.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'.'), "{}", s.id);
                    assert!(!key.contains(".."), "{}", s.id);
                }
                (OsFamily::MacOS, Target::MacPreference { domain, key }) => {
                    assert!(s.id.starts_with("mac."));
                    assert!(
                        domain.starts_with("/Library/Preferences/") && !domain.contains("..") && !domain.ends_with(".plist"),
                        "{}",
                        s.id
                    );
                    assert!(!key.is_empty() && key.bytes().all(|b| b.is_ascii_alphanumeric()), "{}", s.id);
                    assert!(s.value <= 1, "{}: macOS preferences here are booleans", s.id);
                }
                (OsFamily::MacOS, Target::MacFirewall { key }) => {
                    assert!(s.id.starts_with("mac."));
                    assert!(["global", "stealth", "block_all"].contains(&key), "{}", s.id);
                }
                (OsFamily::MacOS, Target::MacGatekeeper) => assert!(s.id.starts_with("mac.") && s.value == 1),
                (OsFamily::MacOS, Target::MacService { label, plist }) => {
                    assert!(s.id.starts_with("mac.") && s.value == 0 && !s.batch, "{}", s.id);
                    assert!(label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.'), "{}", s.id);
                    assert!(
                        plist.starts_with("/System/Library/LaunchDaemons/") && plist.ends_with(".plist") && !plist.contains(".."),
                        "{}",
                        s.id
                    );
                }
                (OsFamily::Linux | OsFamily::MacOS, _)
                | (
                    _,
                    Target::Sysctl { .. }
                    | Target::MacPreference { .. }
                    | Target::MacFirewall { .. }
                    | Target::MacGatekeeper
                    | Target::MacService { .. },
                ) => {
                    panic!("{}: target does not fit its platform", s.id)
                }
                (OsFamily::Windows, t) => {
                    assert!(s.id.starts_with("win."));
                    if let Target::Registry { key, name }
                    | Target::RegistrySz { key, name, .. }
                    | Target::RegistryDelete { key, name }
                    | Target::UserRegistry { key, name } = t
                    {
                        assert!(!key.starts_with('\\') && !key.contains("..") && !name.is_empty(), "{}", s.id);
                    }
                    if let Target::FirewallRuleGroup { group } = t {
                        // Resource ids only: display names change with the language.
                        assert!(group.starts_with("@FirewallAPI.dll,-") && group[18..].bytes().all(|b| b.is_ascii_digit()), "{}", s.id);
                    }
                    if let Target::AuditPol { guid } = t {
                        assert!(guid.len() == 38 && guid.starts_with('{') && guid.ends_with('}'), "{}", s.id);
                    }
                }
                _ => panic!("{}: unexpected family", s.id),
            }
            if s.profile == Some(Profile::Strict) {
                assert!(s.compat.is_some(), "{}: Strict settings must warn about compatibility", s.id);
            }
            if s.profile.is_none() {
                assert!(s.check_id.is_some() || s.id == "win.netbios_pnode", "{}: a fix outside the profiles must name its check", s.id);
            }
            if let Some(c) = s.check_id {
                assert!(crate::frameworks::mapping(c).is_some(), "{}: unknown check {c}", s.id);
            }
            if s.guard.is_some() || s.target.per_item() {
                assert!(!s.batch, "{}: per-item and guarded settings are never batched", s.id);
            }
        }
    }

    #[test]
    fn every_profile_setting_on_windows_is_linked_to_a_check() {
        let windows: Vec<_> = SETTINGS.iter().filter(|s| s.family == OsFamily::Windows && s.profile.is_some()).collect();
        assert_eq!(windows.len(), 16);
        // Hardening no check measures: linking them would promise a finding they cannot clear.
        const UNMEASURED: [&str; 3] = ["win.blank_passwords", "win.smb_signing_client", "win.usb_storage"];
        let unlinked: Vec<_> = windows.iter().filter(|s| s.check_id.is_none()).map(|s| s.id).collect();
        assert_eq!(unlinked, UNMEASURED);
    }

    #[test]
    fn profiles_nest() {
        for family in [OsFamily::Windows, OsFamily::Linux, OsFamily::MacOS] {
            let n: Vec<usize> = Profile::ALL.iter().map(|p| settings(*p, family).count()).collect();
            assert!(n[0] > 0 && n[0] < n[1] && n[1] < n[2], "{family:?}: {n:?}");
            assert!(settings(Profile::Recommended, family).all(|s| s.compat.is_none()), "only Strict breaks things");
        }
        // Fixes outside the profiles never leak into a profile run.
        assert!(
            settings(Profile::Strict, OsFamily::Windows)
                .all(|s| matches!(s.target, Target::Registry { .. } | Target::RegistryEachSubkey { .. }))
        );
    }

    #[test]
    fn profile_names_round_trip() {
        for p in Profile::ALL {
            assert_eq!(Profile::parse(p.as_str()), Some(p));
        }
        assert_eq!(Profile::parse("Strict"), None);
    }

    #[test]
    fn desired_state_satisfies_itself() {
        for s in SETTINGS {
            let item = s.target.per_item().then_some("x");
            let d = s.desired(item);
            assert!(s.satisfied(&d), "{}: {d:?}", s.id);
            assert!(!s.show(&d).is_empty() && !s.change(item).is_empty());
        }
    }

    #[test]
    fn satisfied_reads_each_kind() {
        let p = |stored: Option<u32>, live: Option<u32>, text: Option<&str>| Prior {
            setting_id: "x".into(),
            stored,
            live,
            text: text.map(str::to_owned),
            ..Prior::default()
        };
        let fw = setting("win.fw_public").unwrap();
        assert!(fw.satisfied(&p(Some(1), Some(0), None)), "not configured inbound is block");
        assert!(!fw.satisfied(&p(Some(1), Some(2), None)));
        assert!(!fw.satisfied(&p(Some(0), Some(4), None)));
        assert_eq!(fw.show(&p(Some(0), Some(2), None)), "off, inbound allowed");

        let svc = setting("win.svc_remote_registry").unwrap();
        assert!(!svc.satisfied(&p(Some(4), Some(1), None)), "disabled but still running");
        assert!(svc.satisfied(&p(Some(4), Some(0), None)));
        assert!(svc.satisfied(&p(None, None, None)), "not installed");

        let sz = setting("win.ps_module_names").unwrap();
        assert!(sz.satisfied(&p(None, None, Some("*"))));
        assert!(!sz.satisfied(&p(None, None, Some("Foo"))));

        let del = setting("win.winhttp_proxy").unwrap();
        assert!(!del.satisfied(&p(None, None, Some("3:00ff"))));
        assert!(del.satisfied(&p(None, None, None)));

        let reg = setting("win.uac_consent").unwrap();
        assert!(!reg.satisfied(&p(Some(0), None, None)));
        assert_eq!(
            reg.change(None),
            r#"reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v ConsentPromptBehaviorAdmin /t REG_DWORD /d 5 /f"#
        );
    }

    /// Each fix is tied to the check's own source: the registry key tail and
    /// value name (or rule GUID) the setting writes must be what the check reads.
    #[test]
    fn each_fix_writes_what_its_check_reads() {
        const HARDENING: &str = include_str!("../../../khandaq-os/src/hardening.rs");
        const AUTORUNS: &str = include_str!("../../../khandaq-os/src/autoruns.rs");
        const IDENTITY: &str = include_str!("../../../khandaq-os/src/identity.rs");
        const LOGGING: &str = include_str!("../../../khandaq-os/src/logging.rs");
        const CREDENTIALS: &str = include_str!("../../../khandaq-os/src/credentials.rs");
        const DC: &str = include_str!("../../../khandaq-os/src/dc.rs");
        const LEGACY: &str = include_str!("../../../khandaq-os/src/legacy.rs");
        const BROWSER: &str = include_str!("../../../khandaq-os/src/browser.rs");
        const ASR: &str = include_str!("../../../khandaq-os/src/asr.rs");
        const OFFICE: &str = include_str!("../../../khandaq-os/src/office.rs");
        const REMOTE: &str = include_str!("../../../khandaq-network/src/remote.rs");
        const PROXY: &str = include_str!("../../../khandaq-network/src/proxy.rs");
        const USB: &str = include_str!("../../../khandaq-devices/src/win/policy.rs");
        const ACCOUNTS: &str = include_str!("../../../khandaq-os/src/accounts.rs");
        let table: &[(&str, &str, &str, &[&str])] = &[
            ("win.netbios_off", "os.hardening.netbios", HARDENING, &[r"NetBT\Parameters\Interfaces", "NetbiosOptions"]),
            ("win.autorun_commands", "hw.usb.autoplay", USB, &["NoAutorun"]),
            (
                "win.appinit_off_wow",
                "os.persistence.appinit_dlls",
                AUTORUNS,
                &[r"WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows", "LoadAppInit_DLLs"],
            ),
            ("win.smartscreen_explorer", "os.hardening.smartscreen", HARDENING, &[r"CurrentVersion\Explorer", "SmartScreenEnabled"]),
            (
                "win.always_install_elevated_user",
                "os.identity.always_install_elevated",
                IDENTITY,
                &["INSTALLER_POLICY", "AlwaysInstallElevated"],
            ),
            ("win.autologon_password", "os.identity.autologon", IDENTITY, &["DefaultPassword"]),
            ("win.rdp_off_policy", "net.remote.rdp", REMOTE, &[r"Windows NT\Terminal Services", "fDenyTSConnections"]),
            ("win.rdp_nla_policy", "net.remote.rdp", REMOTE, &[r"Windows NT\Terminal Services", "UserAuthentication"]),
            ("win.remote_assistance_policy", "net.remote.assistance", REMOTE, &[r"Windows NT\Terminal Services", "fAllowToGetHelp"]),
            ("win.ps_transcription", "os.hardening.ps_transcription", LOGGING, &["Transcription", "EnableTranscripting"]),
            (
                "win.rcg_on",
                "os.hardening.remote_credential_guard",
                CREDENTIALS,
                &["CredentialsDelegation", "RestrictedRemoteAdministration"],
            ),
            (
                "win.rcg_type",
                "os.hardening.remote_credential_guard",
                CREDENTIALS,
                &["CredentialsDelegation", "RestrictedRemoteAdministrationType"],
            ),
            ("win.ldap_signing", "os.dc.ldap_signing", DC, &["LDAPServerIntegrity"]),
            ("win.sehop", "os.hardening.exploit_protection", LEGACY, &[r"Session Manager\kernel", "DisableExceptionChainValidation"]),
            ("win.ie11_policy", "os.browser.ie11", BROWSER, &[r"Internet Explorer\Main", "NotifyDisableIEOptions"]),
            ("win.user_pac", "net.proxy.settings", PROXY, &["AutoConfigURL"]),
            ("win.account_password_required", "os.accounts.no_password", ACCOUNTS, &["PasswordRequired"]),
            ("win.hidden_account_show", "os.identity.hidden_accounts", IDENTITY, &[r"SpecialAccounts\UserList"]),
            ("win.edge_smartscreen", "os.browser.policy", BROWSER, &[r"Policies\Microsoft\Edge", "SmartScreenEnabled"]),
            ("win.edge_no_override", "os.browser.policy", BROWSER, &["PreventSmartScreenPromptOverride"]),
            ("win.edge_no_override_files", "os.browser.policy", BROWSER, &["PreventSmartScreenPromptOverrideForFiles"]),
            ("win.chrome_safe_browsing", "os.browser.policy", BROWSER, &[r"Policies\Google\Chrome", "SafeBrowsingProtectionLevel"]),
            ("win.chrome_no_override", "os.browser.policy", BROWSER, &["DisableSafeBrowsingProceedAnyway"]),
        ];
        for (id, check, source, needles) in table {
            let s = setting(id).unwrap_or_else(|| panic!("{id}"));
            assert_eq!(s.check_id, Some(*check), "{id}");
            for n in *needles {
                assert!(source.contains(n), "{id}: its check does not read {n}");
            }
            let wrote = format!("{:?}", s.target);
            for n in needles.iter().filter(|n| **n != "INSTALLER_POLICY" && **n != "PasswordRequired") {
                assert!(wrote.replace(r"\\", r"\").contains(n), "{id}: its target {wrote} does not write {n}");
            }
        }
        // Exactly the values and rules the checks read.
        for (key, name, _) in OFFICE_MACRO_VALUES {
            assert!(
                key.starts_with(r"Software\Policies\Microsoft\Office\16.0\") && key.to_ascii_lowercase().ends_with(r"\security"),
                "{key}"
            );
            assert!(OFFICE.contains(name), "{name}");
        }
        for rule in ASR_OFFICE_RULES.iter().chain(ASR_WIN32_RULE) {
            assert!(ASR.contains(rule), "{rule}");
        }
        for app in ["word", "excel", "powerpoint", "access", "visio"] {
            assert!(OFFICE_MACRO_VALUES.iter().any(|(k, n, _)| *n == "vbawarnings" && k.contains(&format!(r"\{app}\"))), "{app}");
        }
    }

    #[test]
    fn mismatched_settings_no_longer_claim_their_old_check() {
        for id in ["win.blank_passwords", "win.smb_signing_client", "win.usb_storage"] {
            assert_eq!(setting(id).unwrap().check_id, None, "{id}");
        }
        assert_eq!(for_check("os.hardening.netbios").map(|s| s.id).collect::<Vec<_>>(), ["win.netbios_off"]);
        assert!(!for_check("os.hardening.autorun").any(|s| s.id == "win.autorun_commands"));
    }

    #[test]
    fn retired_settings_stay_undoable_but_out_of_everything() {
        let old = setting("win.netbios_pnode").expect("old journal rows name it");
        assert!(old.retired() && !old.batch);
        assert!(!settings(Profile::Strict, OsFamily::Windows).any(|s| s.id == old.id));
        assert_eq!(SETTINGS.iter().filter(|s| s.retired()).map(|s| s.id).collect::<Vec<_>>(), [old.id]);
    }

    #[test]
    fn groups_name_real_settings_of_one_check() {
        let mut seen = HashSet::new();
        for g in GROUPS {
            assert!(g.len() >= 2);
            let check = setting(g[0]).unwrap().check_id;
            for id in *g {
                assert!(seen.insert(*id), "{id} in two groups");
                let s = setting(id).unwrap_or_else(|| panic!("{id}"));
                assert_eq!(s.check_id, check, "{id}");
                assert!(!s.target.per_item(), "{id}: groups have no item");
            }
        }
    }

    #[test]
    fn stock_winhttp_blob_counts_as_no_proxy() {
        let del = setting("win.winhttp_proxy").unwrap();
        let p = |t: &str| Prior { setting_id: del.id.into(), text: Some(t.into()), ..Prior::default() };
        // Version 0x18, counter, flags 1 (direct), no proxy, no bypass.
        assert!(del.satisfied(&p("3:1800000005000000010000000000000000000000")));
        // Flags 3 and a proxy name: a real proxy.
        assert!(!del.satisfied(&p("3:180000000600000003000000080000003a2f2f78")));
        assert!(!del.satisfied(&p("1:180000000500000001000000000000000000")), "not binary");
        assert!(!del.satisfied(&p("3:1800")), "too short");
    }

    #[test]
    fn explorer_smartscreen_is_only_off_when_off() {
        let s = setting("win.smartscreen_explorer").unwrap();
        let p = |t: Option<&str>| Prior { setting_id: s.id.into(), text: t.map(str::to_owned), ..Prior::default() };
        assert!(!s.satisfied(&p(Some("Off"))));
        for ok in [None, Some("Warn"), Some("RequireAdmin")] {
            assert!(s.satisfied(&p(ok)), "{ok:?}");
        }
    }

    #[test]
    fn counted_kinds_are_satisfied_at_zero_and_policy_overrides_when_absent() {
        let net = setting("win.netbios_off").unwrap();
        let p = |stored| Prior { setting_id: "x".into(), stored, ..Prior::default() };
        assert!(net.satisfied(&p(Some(0))) && !net.satisfied(&p(Some(2))));
        let asr = setting("win.asr_office_audit").unwrap();
        assert!(asr.satisfied(&p(Some(0))) && !asr.satisfied(&p(Some(1))));
        let rdp = setting("win.rdp_off_policy").unwrap();
        assert!(rdp.satisfied(&p(None)), "no policy, nothing overrides the local value");
        assert!(rdp.satisfied(&p(Some(1))) && !rdp.satisfied(&p(Some(0))));
        assert!(asr.change(None).contains("AuditMode"));
        assert!(setting("win.asr_office_block").unwrap().change(None).contains("Enabled"));
        assert!(!setting("win.asr_office_block").unwrap().batch_safe(OsFamily::Windows), "Block is never automatic");
    }

    #[test]
    fn old_journal_rows_still_load() {
        // A 1.0.0-rc.1 profile run.
        let json = r#"{"id":"0123456789abcdef0123456789abcdef","profile":"basic","applied_at":"2026-11-01T10:00:00Z",
            "applied_by":"PC\\admin","priors":[{"setting_id":"win.wdigest","stored":null},{"setting_id":"linux.aslr","stored":2,"live":2}]}"#;
        let run: ProfileRun = serde_json::from_str(json).unwrap();
        assert_eq!(run.profile, Some(Profile::Basic));
        assert_eq!(run.priors[1].live, Some(2));
        assert_eq!(run.priors[0].item, None);
        assert_eq!(run.describe(), "the basic profile");
    }
}
