//! Which published guidance each check stands for.
//!
//! Three references, looked up by check id:
//! - the ASD Essential Eight (strategy and the lowest maturity level that
//!   asks for the control, per the November 2023 maturity model);
//! - the setting in the Microsoft security baselines (Windows) or the CIS
//!   benchmark wording (Linux) the check reads;
//! - MITRE ATT&CK techniques the control makes harder (ATT&CK v20, where
//!   the old T1562 sub-techniques moved to Defense Impairment, T1685+).
//!
//! Levels are the lowest that asks for the control. Two carry a scope note:
//! unsupported software other than browsers, office, email, PDF and security
//! products is ML3, not ML1 (`sw.eol`), and script block logging is ML2 for
//! internet-facing servers but ML3 for workstations.
//!
//! The table is data, not logic: no check reads it. Every check a platform
//! registers must have an entry, which `khandaq-agent`'s registry tests
//! enforce, so a new check cannot ship unmapped. An empty list means the
//! framework has nothing that fits, not that nobody looked.

use serde::Serialize;

/// The eight mitigation strategies, in ASD's order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum E8 {
    ApplicationControl,
    PatchApplications,
    OfficeMacros,
    UserApplicationHardening,
    RestrictAdminPrivileges,
    PatchOperatingSystems,
    MultiFactorAuthentication,
    RegularBackups,
}

impl E8 {
    pub const ALL: [E8; 8] = [
        E8::ApplicationControl,
        E8::PatchApplications,
        E8::OfficeMacros,
        E8::UserApplicationHardening,
        E8::RestrictAdminPrivileges,
        E8::PatchOperatingSystems,
        E8::MultiFactorAuthentication,
        E8::RegularBackups,
    ];

    pub fn title(self) -> &'static str {
        match self {
            E8::ApplicationControl => "Application control",
            E8::PatchApplications => "Patch applications",
            E8::OfficeMacros => "Configure Microsoft Office macro settings",
            E8::UserApplicationHardening => "User application hardening",
            E8::RestrictAdminPrivileges => "Restrict administrative privileges",
            E8::PatchOperatingSystems => "Patch operating systems",
            E8::MultiFactorAuthentication => "Multi-factor authentication",
            E8::RegularBackups => "Regular backups",
        }
    }
}

/// One Essential Eight requirement: the strategy and the maturity level
/// (1–3) at which it first appears.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct E8Ref {
    pub strategy: E8,
    pub level: u8,
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct Mapping {
    pub check_id: &'static str,
    pub essential_eight: &'static [E8Ref],
    /// Baseline settings, prefixed with their source.
    pub baselines: &'static [&'static str],
    /// ATT&CK technique ids, e.g. `T1003.001`.
    pub attack: &'static [&'static str],
}

/// AI-specific references for an AI check, monitor, setting or behaviour
/// rule: MITRE ATLAS techniques (atlas-data 5.6.0), the OWASP Top 10 for LLM
/// Applications 2026 (`LLM01`..`LLM10`) and the OWASP Top 10 for Agentic
/// Applications 2026 (`ASI01`..`ASI10`). Ids only; the titles are the
/// frameworks' own. Behaviour rules are keyed by their Sigma rule id; their
/// ATT&CK tags live in the rule file.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct AiMapping {
    pub id: &'static str,
    pub atlas: &'static [&'static str],
    pub owasp_llm: &'static [&'static str],
    pub owasp_agentic: &'static [&'static str],
}

pub fn ai_mapping(id: &str) -> Option<&'static AiMapping> {
    AI_MAPPINGS.iter().find(|m| m.id == id)
}

const fn ai(
    id: &'static str,
    atlas: &'static [&'static str],
    owasp_llm: &'static [&'static str],
    owasp_agentic: &'static [&'static str],
) -> AiMapping {
    AiMapping { id, atlas, owasp_llm, owasp_agentic }
}

/// Every `sw.ai.*` and `net.ai.*` check, the AI storage report, the
/// `sw.ai.changes` monitor, the decoy setting and the AI agent behaviour
/// rules (`rules/sigma/khandaq/khandaq-ai-agents.yml`). Tests keep it complete.
pub static AI_MAPPINGS: &[AiMapping] = &[
    ai("sw.ai.tools", &["AML.T0112.000"], &[], &["ASI10"]),
    ai("sw.ai.approved", &["AML.T0112.000", "AML.T0103"], &["LLM03"], &["ASI03", "ASI10"]),
    ai("sw.ai.config", &["AML.T0081", "AML.T0083"], &["LLM03", "LLM02"], &["ASI02", "ASI03", "ASI05"]),
    ai("sw.ai.mcp", &["AML.T0010.005", "AML.T0104", "AML.T0109", "AML.T0083"], &["LLM04", "LLM02"], &["ASI04", "ASI02"]),
    ai("sw.ai.skills", &["AML.T0010.005", "AML.T0011.002"], &["LLM04"], &["ASI04", "ASI05"]),
    ai("sw.ai.rules", &["AML.T0051.001", "AML.T0068"], &["LLM01"], &["ASI01", "ASI06"]),
    ai("sw.ai.extensions", &["AML.T0010.001"], &["LLM04"], &["ASI04"]),
    ai("sw.ai.models", &["AML.T0010.003", "AML.T0011.000"], &["LLM04", "LLM05"], &["ASI04", "ASI05"]),
    ai("sw.ai.changes", &["AML.T0081", "AML.T0104"], &["LLM04"], &["ASI04", "ASI10"]),
    ai("net.ai.servers", &["AML.T0049"], &["LLM02", "LLM06"], &["ASI03"]),
    ai("net.ai.openclaw", &["AML.T0049", "AML.T0081"], &["LLM03"], &["ASI03", "ASI05"]),
    ai("net.ai.env", &["AML.T0008.005"], &["LLM02"], &["ASI04"]),
    ai("net.ai.tunnels", &["AML.T0049"], &["LLM03"], &["ASI03", "ASI10"]),
    ai("os.storage.ai", &[], &[], &[]),
    ai("behaviour.decoys", &["AML.T0055", "AML.T0083"], &["LLM02"], &["ASI03"]),
    // AI agent behaviour rules, by Sigma rule id.
    ai("7d1c6f8e-3a52-4f0b-9b8e-2a6a0d6f1201", &["AML.T0055"], &["LLM02", "LLM03"], &["ASI03"]),
    ai("7d1c6f8e-3a52-4f0b-9b8e-2a6a0d6f1202", &["AML.T0055"], &["LLM02", "LLM03"], &["ASI03"]),
    ai("7d1c6f8e-3a52-4f0b-9b8e-2a6a0d6f1203", &["AML.T0102"], &["LLM03"], &["ASI10"]),
    ai("7d1c6f8e-3a52-4f0b-9b8e-2a6a0d6f1204", &["AML.T0102"], &["LLM03"], &["ASI10"]),
    ai("7d1c6f8e-3a52-4f0b-9b8e-2a6a0d6f1205", &["AML.T0102"], &["LLM03"], &["ASI02"]),
    ai("7d1c6f8e-3a52-4f0b-9b8e-2a6a0d6f1206", &["AML.T0102", "AML.T0011.003"], &["LLM10", "LLM03"], &["ASI05"]),
    ai("7d1c6f8e-3a52-4f0b-9b8e-2a6a0d6f1207", &["AML.T0102"], &["LLM03"], &["ASI10"]),
    ai("7d1c6f8e-3a52-4f0b-9b8e-2a6a0d6f1208", &["AML.T0102"], &["LLM03"], &["ASI10"]),
];

pub fn mapping(check_id: &str) -> Option<&'static Mapping> {
    MAPPINGS.iter().find(|m| m.check_id == check_id)
}

/// Strategies no check covers at any level. Shown next to an Essential
/// Eight summary so an empty column is never read as compliance.
pub fn uncovered_e8() -> Vec<E8> {
    E8::ALL.into_iter().filter(|s| !MAPPINGS.iter().any(|m| m.essential_eight.iter().any(|r| r.strategy == *s))).collect()
}

const fn e8(strategy: E8, level: u8) -> E8Ref {
    E8Ref { strategy, level }
}

const fn m(
    check_id: &'static str,
    essential_eight: &'static [E8Ref],
    baselines: &'static [&'static str],
    attack: &'static [&'static str],
) -> Mapping {
    Mapping { check_id, essential_eight, baselines, attack }
}

const NONE: &[&str] = &[];
const NO_E8: &[E8Ref] = &[];

const PATCH_OS_1: &[E8Ref] = &[e8(E8::PatchOperatingSystems, 1)];
const PATCH_APPS_1: &[E8Ref] = &[e8(E8::PatchApplications, 1)];
const ADMIN_1: &[E8Ref] = &[e8(E8::RestrictAdminPrivileges, 1)];

pub static MAPPINGS: &[Mapping] = &[
    // Hardware and boot
    m("hw.tpm.present", NO_E8, NONE, NONE),
    m("hw.tpm.version", NO_E8, NONE, NONE),
    m("hw.tpm.ready", NO_E8, NONE, NONE),
    m("hw.boot.uefi", NO_E8, &["Microsoft security baseline: Require Platform Security Features, Secure Boot"], &["T1542.003"]),
    m("hw.boot.secure_boot", NO_E8, &["Microsoft security baseline: Require Platform Security Features, Secure Boot"], &["T1542.003"]),
    m("hw.boot.ca2023", PATCH_OS_1, NONE, &["T1542.003"]),
    m("hw.vbs.enabled", NO_E8, &["Microsoft security baseline: Turn On Virtualization Based Security"], &["T1068"]),
    m(
        "hw.vbs.hvci",
        &[e8(E8::RestrictAdminPrivileges, 3)],
        &["Microsoft security baseline: Virtualization Based Protection of Code Integrity, Enabled with UEFI lock"],
        &["T1068", "T1014"],
    ),
    m(
        "hw.vbs.credential_guard",
        &[e8(E8::RestrictAdminPrivileges, 3)],
        &["Microsoft security baseline: Credential Guard Configuration, Enabled with UEFI lock"],
        &["T1003.001", "T1550.002"],
    ),
    m("hw.cpu.speculation", PATCH_OS_1, NONE, NONE),
    m(
        "hw.dma.kernel_protection",
        NO_E8,
        &["Microsoft security baseline: Enumeration policy for external devices incompatible with Kernel DMA Protection, Block All"],
        &["T1200"],
    ),
    m("hw.driver.blocklist", &[e8(E8::ApplicationControl, 3)], NONE, &["T1068", "T1685"]),
    m("hw.bios.info", NO_E8, NONE, &["T1542.001"]),
    m("hw.boot.shim", NO_E8, NONE, &["T1542.003"]),
    m("hw.fwupd.hsi", NO_E8, NONE, &["T1542.001"]),
    m("hw.kernel.lockdown", NO_E8, NONE, &["T1547.006", "T1014"]),
    // Privacy and devices
    m("hw.privacy.camera", NO_E8, NONE, &["T1125"]),
    m("hw.privacy.microphone", NO_E8, NONE, &["T1123"]),
    m("hw.privacy.location", NO_E8, NONE, NONE),
    m("hw.privacy.switches", NO_E8, NONE, &["T1125", "T1123"]),
    m("hw.usb.devices", NO_E8, NONE, &["T1200"]),
    m("hw.usb.badusb", NO_E8, NONE, &["T1200"]),
    m("hw.usb.storage_history", NO_E8, NONE, &["T1052.001", "T1091"]),
    m("hw.usb.storage_policy", NO_E8, NONE, &["T1052.001", "T1091"]),
    m("hw.usb.autoplay", NO_E8, &["Microsoft security baseline: Turn off Autoplay, All drives"], &["T1091"]),
    m("hw.bluetooth.adapter", NO_E8, NONE, &["T1011.001"]),
    m("hw.bluetooth.paired", NO_E8, NONE, &["T1011.001"]),
    // Operating system updates
    m("os.update.reboot_pending", PATCH_OS_1, NONE, NONE),
    m("os.update.build", PATCH_OS_1, NONE, NONE),
    m("os.update.latest_age", PATCH_OS_1, NONE, &["T1068", "T1210"]),
    m("os.update.pending", PATCH_OS_1, NONE, &["T1068", "T1210"]),
    m("os.lifecycle.support", PATCH_OS_1, NONE, &["T1068", "T1210"]),
    m("os.update.pending_security", PATCH_OS_1, NONE, &["T1068", "T1210"]),
    m("os.update.auto_updates", PATCH_OS_1, &["CIS Ubuntu: Ensure updates, patches, and additional security software are installed"], NONE),
    m("os.update.livepatch", PATCH_OS_1, NONE, &["T1068"]),
    m("os.update.release_support", PATCH_OS_1, NONE, &["T1068", "T1210"]),
    m("os.update.ubuntu_pro", PATCH_OS_1, NONE, &["T1068", "T1210"]),
    // Microsoft Defender
    m("os.defender.antivirus", NO_E8, NONE, &["T1685"]),
    m("os.defender.realtime", NO_E8, &["Microsoft security baseline: Allow Realtime Monitoring, Allowed"], &["T1685"]),
    m("os.defender.tamper", NO_E8, NONE, &["T1685"]),
    m("os.defender.signatures", NO_E8, NONE, &["T1685"]),
    m("os.defender.scan", NO_E8, NONE, NONE),
    m("os.defender.pua", NO_E8, &["Microsoft security baseline: Configure detection for potentially unwanted applications, Block"], NONE),
    m("os.defender.exclusions", NO_E8, NONE, &["T1685"]),
    m("os.defender.threats", NO_E8, NONE, NONE),
    // Disk encryption
    m("os.bitlocker.os_volume", NO_E8, NONE, NONE),
    m("os.encryption.root_volume", NO_E8, NONE, NONE),
    // Cryptography strength
    m("os.bitlocker.method", NO_E8, NONE, NONE),
    m("os.bitlocker.protectors", NO_E8, NONE, &["T1200"]),
    m("os.ssh.crypto", NO_E8, NONE, &["T1557", "T1040"]),
    m("os.ssh.user_keys", NO_E8, NONE, &["T1552.004"]),
    m("os.crypto.tls13", NO_E8, NONE, &["T1557", "T1040"]),
    m("os.crypto.dotnet_tls", NO_E8, NONE, &["T1557", "T1040"]),
    m("os.crypto.kerberos_etypes", NO_E8, NONE, &["T1558.003"]),
    // macOS built-in protections (no baseline wording: CIS macOS text is not licensed for reuse)
    m("os.hardening.sip", NO_E8, NONE, &["T1685"]),
    m("os.hardening.authenticated_root", NO_E8, NONE, &["T1542"]),
    m("os.hardening.gatekeeper", NO_E8, NONE, &["T1204.002", "T1553.001"]),
    m("os.hardening.xprotect", NO_E8, NONE, &["T1685"]),
    m("os.hardening.screen_lock", NO_E8, NONE, NONE),
    m("os.privacy.full_disk_access", NO_E8, NONE, NONE),
    m("os.accounts.autologin", NO_E8, NONE, NONE),
    // Windows hardening
    m(
        "os.hardening.smb1",
        NO_E8,
        &[
            "Microsoft security baseline: Configure SMB v1 server, Disabled",
            "Microsoft security baseline: Configure SMB v1 client driver, Disable driver",
        ],
        &["T1210"],
    ),
    m(
        "os.hardening.lsa_protection",
        &[e8(E8::RestrictAdminPrivileges, 3)],
        &["Microsoft security baseline: Configure LSASS to run as a protected process, Enabled with UEFI Lock"],
        &["T1003.001"],
    ),
    m(
        "os.hardening.uac",
        NO_E8,
        &["Microsoft security baseline: User Account Control, Run all administrators in Admin Approval Mode, Enabled"],
        &["T1548.002"],
    ),
    m("os.hardening.powershell_v2", &[e8(E8::UserApplicationHardening, 3)], NONE, &["T1059.001", "T1689"]),
    m(
        "os.hardening.wdigest",
        NO_E8,
        &["Microsoft security baseline (Windows 11 24H2 and earlier): WDigest Authentication, Disabled"],
        &["T1003.001"],
    ),
    m("os.hardening.llmnr", NO_E8, &["Microsoft security baseline: Turn off multicast name resolution, Enabled"], &["T1557.001"]),
    m("os.hardening.netbios", NO_E8, &["CIS Windows: NetBT NodeType configuration, P-node"], &["T1557.001"]),
    m(
        "os.hardening.autorun",
        NO_E8,
        &["Microsoft security baseline: Set the default behavior for AutoRun, Do not execute any autorun commands"],
        &["T1091"],
    ),
    m(
        "os.hardening.ps_scriptblock_logging",
        &[e8(E8::UserApplicationHardening, 2)],
        &["Microsoft security baseline: Turn on PowerShell Script Block Logging, Enabled"],
        &["T1059.001"],
    ),
    m(
        "os.hardening.smartscreen",
        NO_E8,
        &["Microsoft security baseline: Configure Windows Defender SmartScreen, Warn and prevent bypass"],
        &["T1204.002", "T1566.001"],
    ),
    m(
        "os.hardening.process_cmdline_audit",
        &[e8(E8::UserApplicationHardening, 2)],
        &[
            "Microsoft security baseline: Audit Process Creation, Success",
            "CIS Windows: Include command line in process creation events, Enabled",
        ],
        &["T1059"],
    ),
    m("os.hardening.ps_module_logging", &[e8(E8::UserApplicationHardening, 2)], NONE, &["T1059.001"]),
    m("os.hardening.ps_transcription", &[e8(E8::UserApplicationHardening, 2)], NONE, &["T1059.001"]),
    m("os.hardening.netfx3", &[e8(E8::UserApplicationHardening, 3)], NONE, &["T1689"]),
    m("os.hardening.ps_clm", &[e8(E8::UserApplicationHardening, 3)], NONE, &["T1059.001"]),
    m("os.hardening.remote_credential_guard", &[e8(E8::RestrictAdminPrivileges, 3)], NONE, &["T1003", "T1550.002", "T1021.001"]),
    // Application control, Office and attack surface reduction
    m("os.appcontrol.enforced", &[e8(E8::ApplicationControl, 1)], NONE, &["T1204.002", "T1218", "T1059"]),
    m(
        "os.office.macros",
        &[e8(E8::OfficeMacros, 1)],
        &[
            "Microsoft 365 Apps security baseline: Block macros from running in Office files from the Internet, Enabled",
            "Microsoft 365 Apps security baseline: VBA Macro Notification Settings, Disable all except digitally signed macros",
        ],
        &["T1566.001", "T1204.002", "T1059.005"],
    ),
    m(
        "os.office.macro_win32_api",
        &[e8(E8::OfficeMacros, 2)],
        &["Microsoft security baseline: Attack surface reduction, Block Win32 API calls from Office macros, Block"],
        &["T1059.005", "T1106"],
    ),
    m(
        "os.asr.rules",
        &[e8(E8::UserApplicationHardening, 2)],
        &[
            "Microsoft security baseline: Attack surface reduction, Office and Adobe Reader child process, executable content and code injection rules, Block",
        ],
        &["T1204.002", "T1055", "T1059.005"],
    ),
    // Browsers
    m("os.browser.ie11", &[e8(E8::UserApplicationHardening, 1)], NONE, &["T1189", "T1203"]),
    m(
        "os.browser.policy",
        &[e8(E8::UserApplicationHardening, 1)],
        &["Microsoft Edge security baseline: Prevent bypassing Microsoft Defender SmartScreen prompts for sites, Enabled"],
        &["T1189", "T1566.002"],
    ),
    // Storage: a full system drive stops OS and definition updates.
    m("os.storage.free_space", NO_E8, NONE, NONE),
    m("os.storage.auto_cleanup", NO_E8, NONE, NONE),
    m("os.storage.caches", NO_E8, NONE, NONE),
    // Storage reports (wave 3): space only, except memory dumps, which hold credentials from memory.
    m("os.storage.dev", NO_E8, NONE, NONE),
    m("os.storage.ai", NO_E8, NONE, NONE),
    m("os.storage.dumps", NO_E8, NONE, &["T1003"]),
    // Machine health (wave 5): what slows start-up and running. Start-up items are also where persistence hides.
    m("os.health.startup", NO_E8, NONE, &["T1547.001", "T1053.005", "T1543.003"]),
    m("os.health.memory", NO_E8, NONE, NONE),
    m("os.health.leftovers", NO_E8, NONE, NONE),
    m("os.health.footprint", NO_E8, NONE, NONE),
    // Machine health (wave 5): drive wear, TRIM, power, slow-downs and background load. No attack technique.
    m("hw.disk.health", NO_E8, NONE, NONE),
    m("hw.disk.trim", NO_E8, NONE, NONE),
    m("os.power.plan", NO_E8, NONE, NONE),
    m("os.power.throttling", NO_E8, NONE, NONE),
    m("os.search.dev_folders", NO_E8, NONE, NONE),
    m("os.defender.dev_load", NO_E8, NONE, NONE),
    m("sw.browser.bloat", NO_E8, NONE, NONE),
    // Backups
    m("os.backup.recent", &[e8(E8::RegularBackups, 1)], NONE, &["T1486", "T1490", "T1485"]),
    // Linux hardening
    m(
        "os.hardening.apparmor",
        NO_E8,
        &[
            "CIS Ubuntu: Ensure AppArmor is enabled in the bootloader configuration",
            "CIS Ubuntu: Ensure all AppArmor Profiles are enforcing",
        ],
        NONE,
    ),
    m("os.hardening.auditd", NO_E8, &["CIS Ubuntu: Ensure auditd service is enabled and active"], &["T1685.004"]),
    m(
        "os.hardening.sysctl",
        NO_E8,
        &[
            "CIS Ubuntu: Ensure IP forwarding is disabled",
            "CIS Ubuntu: Ensure packet redirect sending is disabled",
            "CIS Ubuntu: Ensure ICMP redirects are not accepted",
        ],
        &["T1557"],
    ),
    // Accounts
    m("os.accounts.admins", ADMIN_1, NONE, &["T1078.003", "T1098"]),
    m("os.accounts.guest", NO_E8, &["CIS Windows: Accounts, Guest account status, Disabled"], &["T1078.001"]),
    m(
        "os.accounts.no_password",
        NO_E8,
        &["Microsoft security baseline: Accounts, Limit local account use of blank passwords to console logon only, Enabled"],
        &["T1078.003"],
    ),
    m("os.accounts.builtin_admin", NO_E8, &["CIS Windows: Accounts, Administrator account status, Disabled"], &["T1078.001"]),
    m("os.accounts.sudo_nopasswd", ADMIN_1, &["CIS Ubuntu: Ensure users must provide password for privilege escalation"], &["T1548.003"]),
    m(
        "os.accounts.laps",
        &[e8(E8::RestrictAdminPrivileges, 2)],
        &["CIS Windows: Configure password backup directory, Enabled: Active Directory or Microsoft Entra ID"],
        &["T1078.003", "T1550.002"],
    ),
    m("os.accounts.uid0", ADMIN_1, &["CIS Ubuntu: Ensure root is the only UID 0 account"], &["T1078.003", "T1136.001"]),
    // Persistence
    m("os.persistence.run_keys", NO_E8, NONE, &["T1547.001"]),
    m("os.persistence.startup_folders", NO_E8, NONE, &["T1547.001"]),
    m("os.persistence.scheduled_tasks", NO_E8, NONE, &["T1053.005"]),
    m("os.persistence.services", NO_E8, NONE, &["T1543.003"]),
    m("os.persistence.wmi_consumers", NO_E8, NONE, &["T1546.003"]),
    m("os.persistence.rc_local", NO_E8, NONE, &["T1037.004"]),
    m("os.persistence.systemd_units", NO_E8, NONE, &["T1543.002"]),
    // SSH
    m("os.ssh.root_login", ADMIN_1, &["CIS Ubuntu: Ensure sshd PermitRootLogin is disabled"], &["T1021.004", "T1078.003"]),
    m("os.ssh.password_auth", NO_E8, NONE, &["T1110"]),
    m("os.ssh.empty_passwords", NO_E8, &["CIS Ubuntu: Ensure sshd PermitEmptyPasswords is disabled"], &["T1078.003"]),
    m("os.ssh.x11_forwarding", NO_E8, &["CIS Ubuntu: Ensure sshd X11Forwarding is disabled"], &["T1021.004"]),
    // Domain controllers
    m(
        "os.dc.ldap_signing",
        NO_E8,
        &["Microsoft security baseline (DC): Domain controller, LDAP server signing requirements, Require signing"],
        &["T1557"],
    ),
    m(
        "os.dc.ntlmv1",
        NO_E8,
        &["Microsoft security baseline: Network security, LAN Manager authentication level, Send NTLMv2 response only. Refuse LM & NTLM"],
        &["T1557.001", "T1550.002"],
    ),
    m(
        "os.dc.print_spooler",
        NO_E8,
        &["Microsoft security baseline (DC): Allow Print Spooler to accept client connections, Disabled"],
        &["T1068", "T1187"],
    ),
    m(
        "os.dc.smb_signing",
        NO_E8,
        &["Microsoft security baseline: Microsoft network server, Digitally sign communications (always), Enabled"],
        &["T1557"],
    ),
    // Software
    m("sw.inventory", PATCH_APPS_1, NONE, NONE),
    m("sw.vuln.kev", PATCH_APPS_1, NONE, &["T1190", "T1203"]),
    m("sw.vuln.osv", &[e8(E8::PatchApplications, 1), e8(E8::PatchOperatingSystems, 1)], NONE, &["T1190", "T1203"]),
    m("sw.vuln.apps", &[e8(E8::PatchApplications, 1)], NONE, &["T1190", "T1203"]),
    m("sw.drivers.vulnerable", NO_E8, NONE, &["T1068", "T1562.001"]),
    m("sw.eol", PATCH_APPS_1, NONE, &["T1190", "T1203"]),
    m("sw.updates", &[e8(E8::PatchApplications, 1), e8(E8::PatchOperatingSystems, 1)], NONE, NONE),
    m("sw.winget.upgrades", PATCH_APPS_1, NONE, NONE),
    m("sw.browser.extensions", NO_E8, NONE, &["T1176.001"]),
    m(
        "sw.browser.safebrowsing",
        NO_E8,
        &["Microsoft Edge security baseline: Configure Microsoft Defender SmartScreen, Enabled"],
        &["T1189", "T1566.002"],
    ),
    // AI agents (OWASP Agentic/LLM Top 10 and MITRE ATLAS not modelled yet: no
    // framework field for them). Candidates for when they are: rules LLM01 /
    // AML.T0051 (prompt injection), extensions and models LLM03 / AML.T0010
    // (supply chain), models AML.T0011.000 (unsafe ML artifacts).
    m("sw.ai.tools", NO_E8, NONE, NONE),
    m("sw.ai.config", NO_E8, NONE, &["T1059", "T1546"]),
    m("sw.ai.mcp", NO_E8, NONE, &["T1195.002", "T1552.001"]),
    m("sw.ai.skills", NO_E8, NONE, &["T1195.002"]),
    m("sw.ai.rules", NO_E8, NONE, &["T1027"]),
    m("sw.ai.extensions", NO_E8, NONE, &["T1176.002", "T1195.002"]),
    m("sw.ai.models", NO_E8, NONE, &["T1195.002", "T1204.002"]),
    m("net.ai.servers", NO_E8, NONE, &["T1133", "T1190"]),
    m("net.ai.openclaw", NO_E8, NONE, &["T1190", "T1189"]),
    m("net.ai.env", NO_E8, NONE, &["T1557"]),
    m("net.ai.tunnels", NO_E8, NONE, &["T1572", "T1219.001"]),
    m("sw.ai.approved", NO_E8, NONE, NONE),
    // Developer tools, Docker and browsers (wave 2).
    m("sw.dev.git_credentials", NO_E8, NONE, &["T1552.001"]),
    m("sw.dev.pip_index", NO_E8, NONE, &["T1195.001"]),
    m("sw.browser.notifications", NO_E8, NONE, &["T1204.001", "T1566.002"]),
    m(
        "net.docker.tcp",
        NO_E8,
        &["CIS Docker Benchmark: Ensure TLS authentication for Docker daemon is configured"],
        &["T1610", "T1611", "T1133"],
    ),
    m("os.identity.docker_access", ADMIN_1, NONE, &["T1611", "T1548"]),
    m("sw.remote.installed", NO_E8, NONE, &["T1219.002"]),
    m("sw.remote.sessions", NO_E8, NONE, &["T1219.002", "T1021"]),
    // Network
    m(
        "net.firewall.profiles",
        NO_E8,
        &["Microsoft security baseline: Windows Defender Firewall, Firewall state, On (Domain, Private and Public)"],
        &["T1686"],
    ),
    m("net.firewall.remote_rules", NO_E8, NONE, &["T1021.001", "T1686"]),
    m("net.ports.listening", NO_E8, NONE, &["T1210"]),
    m(
        "net.remote.rdp",
        NO_E8,
        &["CIS Windows: Require user authentication for remote connections by using Network Level Authentication, Enabled"],
        &["T1021.001"],
    ),
    m("net.remote.services", NO_E8, NONE, &["T1021.006"]),
    m(
        "net.remote.assistance",
        NO_E8,
        &[
            "CIS Windows: Configure Offer Remote Assistance, Disabled",
            "Microsoft security baseline: Configure Solicited Remote Assistance, Disabled",
        ],
        &["T1021"],
    ),
    m("net.remote.smb_shares", NO_E8, NONE, &["T1021.002", "T1039"]),
    m("net.remote.ssh", NO_E8, NONE, &["T1021.004"]),
    m("net.wifi.encryption", NO_E8, NONE, &["T1557"]),
    m("net.wifi.open_profiles", NO_E8, NONE, &["T1557", "T1557.004"]),
    m("net.dns.servers", NO_E8, NONE, &["T1557"]),
    m("net.dns.dhcp", NO_E8, NONE, &["T1557", "T1584"]),
    m("net.proxy.settings", NO_E8, NONE, &["T1557", "T1090"]),
    m("net.hosts.redirects", NO_E8, NONE, &["T1557", "T1685"]),
    m("net.certs.roots", NO_E8, NONE, &["T1553.004"]),
    m("net.router.upnp", NO_E8, NONE, &["T1133", "T1090"]),
    // Identity
    m(
        "os.identity.screen_lock",
        NO_E8,
        &[
            "Microsoft security baseline: Interactive logon, Machine inactivity limit, 900 seconds",
            "DISA STIG: session lock after 15 minutes of inactivity",
        ],
        &["T1078"],
    ),
    m(
        "os.identity.sleep_lock",
        NO_E8,
        &["Microsoft security baseline: Require a password when a computer wakes (plugged in and on battery), Enabled"],
        &["T1078"],
    ),
    m("os.identity.autologon", NO_E8, &["DISA STIG: automatic logons must be disabled"], &["T1552.002", "T1078.003"]),
    m(
        "os.identity.password_policy",
        NO_E8,
        &[
            "Microsoft security baseline: Account lockout threshold, 10 invalid logon attempts",
            "Microsoft security baseline: Minimum password length, 14 characters",
        ],
        &["T1110.001", "T1110.003"],
    ),
    m("os.identity.hello", &[e8(E8::MultiFactorAuthentication, 1)], NONE, &["T1110", "T1556"]),
    m("os.identity.online_account", &[e8(E8::MultiFactorAuthentication, 1)], NONE, &["T1110", "T1078.004"]),
    m("os.identity.cached_logons", NO_E8, &["DISA STIG: caching of logon credentials must be limited"], &["T1003.005"]),
    m(
        "os.identity.always_install_elevated",
        ADMIN_1,
        &["Microsoft security baseline: Always install with elevated privileges, Disabled"],
        &["T1548.002", "T1218.007"],
    ),
    m(
        "os.identity.no_lm_hash",
        NO_E8,
        &["Microsoft security baseline: Network security, Do not store LAN Manager hash value on next password change, Enabled"],
        &["T1003.002", "T1110.002"],
    ),
    m(
        "os.identity.restrict_anonymous",
        NO_E8,
        &["Microsoft security baseline: Network access, Do not allow anonymous enumeration of SAM accounts and shares, Enabled"],
        &["T1087.001", "T1135"],
    ),
    m("os.identity.unattend", NO_E8, NONE, &["T1552.001"]),
    m("os.identity.hidden_accounts", ADMIN_1, NONE, &["T1564.002", "T1136.001"]),
    m("os.identity.faillock", NO_E8, &["DISA STIG (Ubuntu): lock an account after three unsuccessful logon attempts"], &["T1110.001"]),
    m("os.identity.password_ageing", NO_E8, &["DISA STIG (Ubuntu): password lifetime restrictions in /etc/login.defs"], &["T1110"]),
    m("os.identity.docker_group", ADMIN_1, NONE, &["T1611", "T1548"]),
    m("os.identity.password_manager", NO_E8, NONE, &["T1110.004", "T1555.003"]),
    // Persistence, more locations
    m("os.persistence.ifeo", NO_E8, NONE, &["T1546.012"]),
    m("os.persistence.appinit_dlls", NO_E8, NONE, &["T1546.010"]),
    m("os.persistence.winlogon", NO_E8, NONE, &["T1547.004"]),
    m("os.persistence.com_hijack", NO_E8, NONE, &["T1546.015"]),
    m("os.persistence.lsa_packages", NO_E8, NONE, &["T1547.002", "T1547.005", "T1556.002"]),
    m("os.persistence.netsh_helpers", NO_E8, NONE, &["T1546.007"]),
    m("os.persistence.print_monitors", NO_E8, NONE, &["T1547.010"]),
    m("os.persistence.authorized_keys", NO_E8, NONE, &["T1098.004"]),
    m("os.persistence.ld_preload", NO_E8, NONE, &["T1574.006"]),
    m("os.persistence.shell_profiles", NO_E8, NONE, &["T1546.004"]),
    m("os.persistence.udev_rules", NO_E8, NONE, &["T1546.017"]),
    m("os.persistence.pam_modules", NO_E8, NONE, &["T1556.003"]),
    // macOS login window plug-ins.
    m("os.persistence.auth_plugins", NO_E8, NONE, &["T1547.002"]),
    // Defender and legacy protocols
    m("os.defender.cfa", NO_E8, NONE, &["T1486"]),
    m(
        "os.defender.network_protection",
        &[e8(E8::UserApplicationHardening, 1)],
        &["Microsoft security baseline: Prevent users and apps from accessing dangerous websites, Block"],
        &["T1189", "T1071.001"],
    ),
    m("os.legacy.schannel", NO_E8, &["DISA STIG: TLS 1.0 and 1.1 and RC4 must be disabled"], &["T1557", "T1040"]),
    m("os.legacy.cert_padding", NO_E8, NONE, &["T1553.002"]),
    m("os.hardening.exploit_protection", &[e8(E8::UserApplicationHardening, 3)], NONE, &["T1203", "T1068"]),
    m("os.inventory.wsl", NO_E8, NONE, &["T1202"]),
    m("os.update.blacklotus", PATCH_OS_1, NONE, &["T1542.003"]),
    m("os.drivers.vulnerable", &[e8(E8::ApplicationControl, 3)], NONE, &["T1068", "T1685"]),
    m("os.privacy.recall", NO_E8, NONE, &["T1113", "T1005"]),
    // Linux hardening, more
    m("os.hardening.core_dumps", NO_E8, &["DISA STIG (Ubuntu): core dumps must be disabled"], &["T1003.007"]),
    m("os.hardening.suid_files", NO_E8, NONE, &["T1548.001"]),
    m("os.hardening.world_writable", NO_E8, &["DISA STIG (Ubuntu): public directories must have the sticky bit set"], &["T1222.002"]),
    m("os.hardening.tmp_mount", NO_E8, &["DISA STIG (Ubuntu): /tmp mounted with nodev, nosuid and noexec"], &["T1059.004"]),
    m("os.hardening.yama", NO_E8, &["Canonical Ubuntu Security Guide: kernel.yama.ptrace_scope at least 1"], &["T1055.008", "T1003.007"]),
    m("os.update.apt_keys", PATCH_OS_1, NONE, &["T1195.002"]),
    // Home basics
    m("os.backup.restore_points", &[e8(E8::RegularBackups, 1)], NONE, &["T1490"]),
    m("os.device.find_my_device", NO_E8, NONE, NONE),
    // Antivirus
    m("av.scan.detections", NO_E8, NONE, NONE),
    m("av.quarantine.items", NO_E8, NONE, NONE),
    m("av.folder_access", NO_E8, NONE, &["T1486"]),
    m("av.rules.status", NO_E8, NONE, NONE),
    m("av.content.age", NO_E8, NONE, NONE),
    m("av.defender.detections", NO_E8, NONE, NONE),
    m("av.persistence.targets", NO_E8, NONE, &["T1547.001", "T1543.003", "T1053.005", "T1546.003"]),
];

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn ids_are_unique() {
        let mut seen = HashSet::new();
        for m in MAPPINGS {
            assert!(seen.insert(m.check_id), "{} is mapped twice", m.check_id);
        }
    }

    #[test]
    fn references_are_well_formed() {
        for m in MAPPINGS {
            for r in m.essential_eight {
                assert!((1..=3).contains(&r.level), "{}: maturity level {}", m.check_id, r.level);
            }
            for t in m.attack {
                let ok = t.len() >= 5
                    && t.starts_with('T')
                    && t[1..5].bytes().all(|b| b.is_ascii_digit())
                    && (t.len() == 5 || (t.len() == 9 && &t[5..6] == "." && t[6..].bytes().all(|b| b.is_ascii_digit())));
                assert!(ok, "{}: bad ATT&CK id {t}", m.check_id);
            }
            for b in m.baselines {
                let sourced = ["Microsoft ", "CIS ", "DISA STIG", "Canonical Ubuntu Security Guide"].iter().any(|s| b.starts_with(s));
                assert!(sourced, "{}: unsourced baseline {b}", m.check_id);
            }
        }
    }

    #[test]
    fn ai_mappings_are_well_formed_and_complete() {
        let mut seen = HashSet::new();
        for m in AI_MAPPINGS {
            assert!(seen.insert(m.id), "{} is mapped twice", m.id);
            for t in m.atlas {
                let rest = t.strip_prefix("AML.T").unwrap_or_else(|| panic!("{}: bad ATLAS id {t}", m.id));
                let ok = rest.len() == 4 || (rest.len() == 8 && &rest[4..5] == ".");
                assert!(ok && rest.bytes().filter(|b| *b != b'.').all(|b| b.is_ascii_digit()), "{}: bad ATLAS id {t}", m.id);
            }
            for t in m.owasp_llm {
                assert!(t.len() == 5 && t.starts_with("LLM") && (1..=10).contains(&t[3..].parse::<u8>().unwrap_or(0)), "{}: {t}", m.id);
            }
            for t in m.owasp_agentic {
                assert!(t.len() == 5 && t.starts_with("ASI") && (1..=10).contains(&t[3..].parse::<u8>().unwrap_or(0)), "{}: {t}", m.id);
            }
        }
        // Every AI check in the main table has AI references, and the reverse.
        for m in MAPPINGS
            .iter()
            .filter(|m| m.check_id.starts_with("sw.ai.") || m.check_id.starts_with("net.ai.") || m.check_id == "os.storage.ai")
        {
            assert!(ai_mapping(m.check_id).is_some(), "{} has no ATLAS/OWASP entry", m.check_id);
        }
        for m in AI_MAPPINGS.iter().filter(|m| m.id.contains('.') && m.id != "sw.ai.changes" && m.id != "behaviour.decoys") {
            assert!(mapping(m.id).is_some(), "{} is not a mapped check", m.id);
        }
        // Every AI agent behaviour rule is mapped.
        let rules = include_str!("../../khandaq-av/rules/sigma/khandaq/khandaq-ai-agents.yml");
        for rule in rules.split("\n---").filter(|r| r.contains("\nid: ")) {
            let id = rule.lines().find_map(|l| l.strip_prefix("id: ")).unwrap().trim();
            let m = ai_mapping(id).unwrap_or_else(|| panic!("behaviour rule {id} has no ATLAS/OWASP entry"));
            // The rule file's own OWASP Agentic tags and this table agree.
            let tags: Vec<String> =
                rule.lines().filter_map(|l| l.trim().strip_prefix("- owasp.agentic.")).map(|t| t.trim().to_ascii_uppercase()).collect();
            assert_eq!(tags, m.owasp_agentic, "rule {id}");
        }
    }

    #[test]
    fn gaps_are_reported() {
        let gaps = uncovered_e8();
        assert!(gaps.is_empty(), "{gaps:?}");
    }
}
