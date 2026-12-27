//! What to do about each check's finding, as structured steps.
//!
//! The table is data: one entry per check id, giving a [`Tier`], an i18n
//! sentence (`rem.<check id>`, sometimes with a variant suffix), and the
//! places to open, commands to copy and agent fixes to run. The agent calls
//! [`attach`] on every problem finding before publishing it; checks stay
//! unaware of it and keep their English `remediation` text as a fallback.
//!
//! Rules every entry follows:
//! - Fixes name a catalogue setting (`fix.setting {setting, item?}`) or a
//!   fixed agent action. Values always come from the catalogue; the only
//!   thing taken from a finding is which existing item to act on (an
//!   exclusion, a Wi-Fi profile, a certificate thumbprint), and the agent
//!   re-reads and checks that item before it plans.
//! - Commands use language-independent identifiers only: SIDs, audit
//!   policy GUIDs, firewall group resource ids, service and feature names.
//! - `Open` targets are ids in the app's fixed opener table
//!   ([`OPEN_TARGETS`]), or `app:<section>` for a screen of the app itself.

use std::collections::BTreeMap;

use crate::action::FixRef;
use crate::expert::profiles::{self, Target};
use crate::finding::{Finding, Remediation, Step, Tier};
use crate::platform::OsFamily;

#[path = "remedies_macos.rs"]
mod macos;
pub use macos::MAC_OPEN_TARGETS;

/// The agent action that applies one catalogue setting.
pub const FIX_SETTING: &str = "fix.setting";
/// The agent action that applies every safe fix at once.
pub const FIX_BATCH: &str = "fix.batch";
/// Fixed one-shot Windows actions (see the agent's `fixes` module).
pub const DEFENDER_UPDATE: &str = "os.defender.update_signatures";
pub const DEFENDER_REMOVE_THREATS: &str = "os.defender.remove_threats";
pub const BITLOCKER_RESUME: &str = "os.bitlocker.resume";
pub const BITLOCKER_SUSPEND_ONCE: &str = "os.bitlocker.suspend_once";
/// Existing actions in other crates the table points at.
pub const DEFENDER_SCAN: &str = "av.defender.scan";
pub const OS_UPDATE_INSTALL: &str = "os.update.install";
/// Removes one driver package from the driver store (`inf` = `oemNN.inf`).
pub const REMOVE_DRIVER_PACKAGE: &str = "sw.driver.remove_package";
/// winget upgrade of one package (`package` = winget id).
pub const PACKAGE_UPGRADE: &str = "sw.package.upgrade";

/// Every id an `Open` step may use outside the app (`app:*` excluded). The
/// desktop app maps each to a fixed command per platform and refuses
/// anything else; its tests check this list against its table.
pub const OPEN_TARGETS: &[&str] = &[
    // Windows Security pages.
    "windows_security",
    "defender_virus",
    "defender_settings",
    "defender_firewall",
    "defender_app_browser",
    "defender_device_security",
    "defender_core_isolation",
    // Settings pages (some exist on Linux desktops too).
    "updates",
    "updates_options",
    "remote_desktop",
    "wifi",
    "proxy",
    "privacy_camera",
    "privacy_microphone",
    "privacy_location",
    "autoplay",
    "bluetooth",
    "users",
    "signin_options",
    "backup",
    "find_my_device",
    "startup_apps",
    "apps",
    "about",
    // Consoles.
    "firewall_advanced",
    "services",
    "local_users",
    "tpm",
    "certificates_machine",
    "certificates_user",
    "group_policy",
    "uac",
    "bitlocker",
    "task_scheduler",
    "event_viewer",
    "device_manager",
    "shared_folders",
    "network_connections",
    "remote_settings",
    "windows_features",
    // Restarts; the app asks first.
    "restart_now",
    "restart_10min",
    "restart_cancel",
    "firmware",
    // macOS System Settings panes (see `MAC_OPEN_TARGETS`).
    "mac_filevault",
    "mac_firewall",
    "mac_privacy_security",
    "mac_full_disk_access",
    "mac_sharing",
    "mac_lock_screen",
    "mac_network",
];

/// Linux checks whose advice is one sentence chosen by the finding itself:
/// a finding with the summary `sum.<x>` gets `rem.<x>`, with the summary's
/// args. The i18n coverage test requires that sentence wherever one of these
/// checks gives English advice.
pub const LINUX_ADVICE: &[&str] = &[
    "hw.boot.shim",
    "hw.kernel.lockdown",
    "hw.fwupd.hsi",
    "os.update.release_support",
    "os.update.ubuntu_pro",
    "os.update.livepatch",
    "os.hardening.apparmor",
    "os.hardening.auditd",
    "os.ssh.root_login",
    "os.ssh.password_auth",
    "os.ssh.empty_passwords",
    "os.ssh.x11_forwarding",
    "os.ssh.crypto",
    "os.accounts.uid0",
    "os.accounts.sudo_nopasswd",
    "os.encryption.root_volume",
    "os.persistence.systemd_units",
    "os.persistence.rc_local",
    "net.remote.ssh",
];

/// AI agent checks (`khandaq-ai`): one sentence per finding case, `rem.<summary>`,
/// on every platform.
pub const AI_PREFIX: &str = "sw.ai.";
/// The AI network checks, also in `khandaq-ai` and remedied the same way.
pub const AI_NET_PREFIX: &str = "net.ai.";

/// Developer tool, Docker and notification checks: one sentence per finding
/// case, `rem.<summary>`, on every platform (the summary names the file, host
/// or account to act on).
pub const PER_CASE_CHECKS: &[&str] = &[
    "sw.dev.git_credentials",
    "sw.dev.pip_index",
    "net.docker.tcp",
    "os.identity.docker_access",
    "sw.browser.notifications",
    "os.storage.dev",
    "os.storage.ai",
    "os.storage.dumps",
    "os.health.startup",
    "os.health.memory",
    "os.health.leftovers",
    "os.health.footprint",
    // Machine health (wave 5).
    "hw.disk.health",
    "hw.disk.trim",
    "os.power.plan",
    "os.power.throttling",
    "os.search.dev_folders",
    "os.defender.dev_load",
    "sw.browser.bloat",
];

/// The firmware group: settings only the firmware setup screen changes.
const FIRMWARE_CHECKS: &[&str] =
    &["hw.tpm.present", "hw.tpm.ready", "hw.boot.secure_boot", "hw.boot.uefi", "hw.dma.kernel_protection", "hw.vbs.enabled"];

/// English firewall group names (as `net.firewall.remote_rules` reports
/// them) to their language-independent resource ids.
const FIREWALL_GROUPS: &[(&str, u32)] = &[
    ("File and Printer Sharing", 28502),
    ("File and Printer Sharing over SMBDirect", 28602),
    ("File and Printer Sharing (Restrictive)", 28672),
    ("Remote Desktop", 28752),
    ("Remote Desktop (WebSocket)", 28782),
    ("Remote Event Log Management", 29252),
    ("Remote Service Management", 29502),
    ("Windows Remote Management (Compatibility)", 30252),
    ("Windows Remote Management", 30267),
    ("Remote Assistance", 33002),
    ("Remote Scheduled Tasks Management", 33252),
    ("Windows Management Instrumentation (WMI)", 34251),
    ("Remote Volume Management", 34501),
    ("Remote Event Monitor", 36801),
];

/// Fills in `f.remedy` for a problem finding that has none, and `f.fix`
/// from it when the check named no fix of its own. Uses this machine's
/// platform: findings are remedied where they were found.
pub fn attach(f: &mut Finding) {
    attach_on(f, OsFamily::CURRENT);
}

/// [`attach`] for findings from a given platform.
pub fn attach_on(f: &mut Finding, family: OsFamily) {
    if !f.is_problem() || f.remedy.is_some() {
        return;
    }
    let Some(r) = for_finding_on(f, family) else { return };
    if f.fix.is_none() {
        f.fix = r.first_fix().cloned();
    }
    f.remedy = Some(r);
}

/// `fix.setting` for one catalogue setting.
pub fn setting_fix(id: &str, item: Option<&str>) -> FixRef {
    let f = FixRef::new(FIX_SETTING).arg("setting", id);
    match item {
        Some(i) => f.arg("item", i),
        // Marks the fixes "Fix all safe" would include, so the app counts the
        // same settings the planner takes (the planner ignores this argument).
        None if profiles::setting(id).is_some_and(|s| s.batch_safe(s.family)) => f.arg("batch", "1"),
        None => f,
    }
}

/// A POSIX shell single-quoted string literal.
fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// The agent's AI fix (`khandaq-agent/src/ai_fix.rs`).
pub const AI_FIX: &str = "sw.ai.fix";

/// The safe fix for an AI finding, when there is one: a risky setting
/// removed, the MCP server the finding names removed, a gateway bound back to
/// this computer (`sw.ai.fix`), or Ollama's `OLLAMA_HOST` taken out of a
/// Windows user's environment (`fix.setting`). Always planned and approved.
fn ai_fix(f: &Finding, family: OsFamily) -> Option<FixRef> {
    let case = f.summary_key.as_ref().map_or("", |m| m.key.as_str());
    let at = |file: &str| FixRef::new(AI_FIX).arg("file", file);
    match (f.check_id.as_str(), ev(f, "file")) {
        ("sw.ai.config", Some(file))
            if matches!(case, "sum.sw.ai.config.bypass" | "sum.sw.ai.config.broad_allow" | "sum.sw.ai.config.auto_approve") =>
        {
            Some(at(file).arg("setting", ev(f, "setting")?))
        }
        ("sw.ai.mcp", Some(file)) if case == "sum.sw.ai.mcp.project_auto_approve" => Some(at(file).arg("setting", ev(f, "setting")?)),
        ("sw.ai.mcp", Some(file)) => {
            let x = at(file).arg("server", ev(f, "server")?);
            Some(match ev(f, "scope") {
                Some(s) => x.arg("scope", s),
                None => x,
            })
        }
        ("net.ai.openclaw", Some(file)) if case.starts_with("sum.net.ai.openclaw.exposed") => Some(at(file).arg("bind", ev(f, "setting")?)),
        ("net.ai.env", _)
            if family == OsFamily::Windows && case == "sum.net.ai.env.bind_all" && ev(f, "variable") == Some("OLLAMA_HOST") =>
        {
            let sid = ev(f, "registry")?.strip_prefix(r"HKU\")?.strip_suffix(r"\Environment")?;
            is_user_sid(sid).then(|| setting_fix("win.ai_ollama_host", Some(sid)))
        }
        _ => None,
    }
}

/// `sw.ai.*`: the sentence from the summary (it names the tool, server or
/// setting), the safe fix when there is one ([`ai_fix`]), then where to act.
/// A tool is removed from the installed programs; a setting, server or skill
/// is changed in the file or folder the finding names (`file`, or `folder`
/// for skills).
fn ai(f: &Finding, family: OsFamily) -> Remediation {
    let r = R::from_summary(Tier::Manual, f).map_or_else(|| Remediation::new(Tier::Manual), |r| r.r);
    let r = match ai_fix(f, family) {
        Some(x) => Remediation { tier: Tier::Guided, ..r }.fix(x),
        None => r,
    };
    if f.check_id == "sw.ai.tools" {
        // macOS has no installed-apps settings pane: Finder's Applications folder is where an app is removed.
        return if family == OsFamily::MacOS { r.command("sh", "open /Applications", false) } else { r.open("apps") };
    }
    let (place, is_file) = match (ev(f, "file"), ev(f, "folder")) {
        (Some(p), _) => (p, true),
        (None, Some(p)) => (p, false),
        (None, None) => return r.open("app:findings"),
    };
    match family {
        OsFamily::Windows if is_file => {
            r.command("powershell", format!("Invoke-Item -LiteralPath (Split-Path -LiteralPath {})", ps_quote(place)), false)
        }
        OsFamily::Windows => r.command("powershell", format!("Invoke-Item -LiteralPath {}", ps_quote(place)), false),
        OsFamily::MacOS => r.command("sh", format!("open -R {}", sh_quote(place)), false),
        _ if is_file => r.command("sh", format!("xdg-open \"$(dirname -- {})\"", sh_quote(place)), false),
        _ => r.command("sh", format!("xdg-open {}", sh_quote(place)), false),
    }
}

/// The process ids a finding names (`pid` or `pids`), only when they are digits, commas and spaces.
fn process_ids(f: &Finding) -> Option<String> {
    let ids = ev(f, "pid").or_else(|| ev(f, "pids"))?;
    (!ids.is_empty() && ids.chars().all(|c| c.is_ascii_digit() || c == ',' || c == ' ')).then(|| ids.to_string())
}

/// A per-case remedy that carries a one-click fix.
fn auto(mut r: R) -> R {
    r.r.tier = Tier::Auto;
    r
}

fn summary_is(f: &Finding, keys: &[&str]) -> bool {
    f.summary_key.as_ref().is_some_and(|m| keys.contains(&m.key.as_str()))
}

/// [`PER_CASE_CHECKS`]: the summary's own sentence (`rem.<summary>`; none
/// without a summary, as for `sw.ai.*`) and a read-only command that shows the setting.
fn per_case(f: &Finding, family: OsFamily) -> R {
    let r = R::from_summary(Tier::Manual, f).unwrap_or_else(|| R { r: Remediation::new(Tier::Manual), key: String::new() });
    let (win, mac) = (family == OsFamily::Windows, family == OsFamily::MacOS);
    match f.check_id.as_str() {
        "sw.dev.git_credentials" if win => r.ps("git config --show-origin --get-all credential.helper", false),
        "sw.dev.git_credentials" => r.sh("git config --show-origin --get-all credential.helper", false),
        "sw.dev.pip_index" if win => r.ps("py -m pip config debug", false),
        "sw.dev.pip_index" => r.sh("python3 -m pip config debug", false),
        "net.docker.tcp" if win => r.ps("Get-NetTCPConnection -State Listen -LocalPort 2375,2376 -ErrorAction SilentlyContinue", false),
        "net.docker.tcp" if mac => r.sh("lsof -nP -iTCP:2375 -iTCP:2376 -sTCP:LISTEN", false),
        "net.docker.tcp" => r.sh("ss -ltnp '( sport = :2375 or sport = :2376 )'", false),
        "os.identity.docker_access" if win => r.ps("Get-LocalGroupMember -Group docker-users", false),
        "os.identity.docker_access" => r.sh("ls -l /var/run/docker.sock ~/.docker/run/docker.sock", false),
        // Storage reports: the sentence names each tool's own command; Al-Khandaq deletes nothing.
        "os.storage.dev" if win => r.ps(
            r"Get-ChildItem -Directory -ErrorAction SilentlyContinue $env:LOCALAPPDATA\npm-cache, $env:LOCALAPPDATA\pnpm\store, $env:LOCALAPPDATA\pip\Cache, $env:LOCALAPPDATA\uv\cache | ForEach-Object { [pscustomobject]@{ Folder = $_.FullName; GB = [math]::Round((Get-ChildItem -Recurse -File -Force $_.FullName -ErrorAction SilentlyContinue | Measure-Object Length -Sum).Sum / 1GB, 1) } }",
            false,
        ),
        "os.storage.dev" => r.sh("du -sh ~/.npm ~/.cache/pip ~/.cache/uv ~/.cargo/registry ~/Library/Caches/pip 2>/dev/null", false),
        "os.storage.ai" if win => r.ps(
            r"Get-ChildItem -Directory -ErrorAction SilentlyContinue $env:USERPROFILE\.claude\projects, $env:USERPROFILE\.codex\sessions, $env:USERPROFILE\.ollama\models | ForEach-Object { [pscustomobject]@{ Folder = $_.FullName; GB = [math]::Round((Get-ChildItem -Recurse -File -Force $_.FullName -ErrorAction SilentlyContinue | Measure-Object Length -Sum).Sum / 1GB, 1) } }",
            false,
        ),
        "os.storage.ai" => r.sh("du -sh ~/.claude/projects ~/.codex/sessions ~/.ollama/models ~/.cache/huggingface 2>/dev/null", false),
        "os.storage.dumps" if win && ev(f, "hibernation_file").is_some() => r.ps("powercfg /a", false),
        "os.storage.dumps" if win => r.ps(
            r"Get-ChildItem -Force -Recurse -Include *.dmp -ErrorAction SilentlyContinue $env:SystemRoot\MEMORY.DMP, $env:SystemRoot\Minidump, $env:SystemRoot\LiveKernelReports, $env:LOCALAPPDATA\CrashDumps | Select-Object FullName, Length, LastWriteTime",
            false,
        ),
        "os.storage.dumps" if mac => r.sh("ls -lh /cores", false),
        "os.storage.dumps" => r.sh("coredumpctl list; ls -lh /var/crash", false),
        // Machine health: read-only views of what was measured; turning an item off is the finding's own fix.
        "os.health.startup" if win => r.ps("Get-CimInstance Win32_StartupCommand | Format-Table Name, Command, Location -AutoSize", false),
        "os.health.startup" if mac => r.sh("launchctl list | grep -v com.apple", false),
        "os.health.startup" => r.sh("systemd-analyze blame | head -n 20", false),
        "os.health.memory" if win => r.ps(r"Get-Counter '\Memory\Committed Bytes', '\Memory\Commit Limit', '\Memory\Pages Input/sec'", false),
        "os.health.memory" if mac => r.sh("memory_pressure; sysctl vm.swapusage", false),
        "os.health.memory" => r.sh("cat /proc/pressure/memory; free -h; swapon --show", false),
        "os.health.leftovers" => match process_ids(f) {
            Some(ids) if win => r.ps(format!("Get-Process -Id {ids} | Format-Table Id, Name, StartTime, WorkingSet64, Path -AutoSize"), false),
            Some(ids) => r.sh(format!("ps -o pid,ppid,etime,rss,comm -p {}", ids.replace(' ', "")), false),
            None if win => r.ps("Get-Process | Sort-Object WorkingSet64 -Descending | Select-Object -First 15 Id, Name, WorkingSet64, StartTime", false),
            None if mac => r.sh("ps -axmo pid,ppid,etime,rss,comm | head -n 16", false),
            None => r.sh("ps -eo pid,ppid,etime,rss,comm --sort=-rss | head -n 16", false),
        },
        "os.health.footprint" if win => r.ps("Get-Process khandaq* | Format-Table Id, Name, WorkingSet64, CPU, StartTime -AutoSize", false),
        "os.health.footprint" => r.sh("ps -axo pid,etime,rss,comm | grep khandaq", false),
        // Machine health: the sentence says what was measured; the only changes are the three undoable fixes.
        "hw.disk.health" if win => r.ps(
            "Get-PhysicalDisk | Get-StorageReliabilityCounter | Format-List DeviceId, Wear, Temperature, ReadErrorsUncorrected, PowerOnHours",
            true,
        ),
        "hw.disk.health" if mac => r.sh("diskutil info disk0 | grep -i smart", false),
        "hw.disk.health" => r.sh("sudo smartctl -a /dev/nvme0 || sudo smartctl -a /dev/sda", true),
        // One fix per file system that has it off; with no evidence, the NTFS one.
        "hw.disk.trim" if win => {
            let refs = ev(f, "refs") == Some("off");
            let x = if ev(f, "ntfs") == Some("off") || !refs { r.fix(setting_fix("win.trim", None)) } else { r };
            let x = if refs { x.fix(setting_fix("win.trim_refs", None)) } else { x };
            auto(x).cmd("fsutil behavior query DisableDeleteNotify", false)
        }
        "hw.disk.trim" if mac => r.sh("system_profiler SPNVMeDataType SPSerialATADataType | grep -i trim", false),
        "hw.disk.trim" => r.sh("systemctl status fstrim.timer", false),
        // Only a power-saving plan is switched; battery saver is the person's own switch.
        "os.power.plan" if win && summary_is(f, &["sum.os.power.plan.desktop_saver", "sum.os.power.plan.plugged_saver"]) => {
            auto(r.fix(setting_fix("win.power_balanced", None))).cmd("powercfg /getactivescheme", false)
        }
        "os.power.plan" if win => r.cmd("powercfg /getactivescheme", false),
        "os.power.plan" if mac => r.sh("pmset -g | grep lowpowermode", false),
        "os.power.plan" => r.sh("powerprofilesctl get", false),
        "os.power.throttling" if win => r.ps(
            "Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='Microsoft-Windows-Kernel-Processor-Power'; Id=37} -MaxEvents 5 | Format-List TimeCreated, Message",
            false,
        ),
        "os.power.throttling" if mac => r.sh("pmset -g therm", false),
        "os.power.throttling" => r.sh("grep . /sys/devices/system/cpu/cpu*/thermal_throttle/*_count", false),
        // One fix per indexed folder; the agent checks each path again before touching the index.
        "os.search.dev_folders" => {
            let folders: Vec<&str> = ev(f, "folders").unwrap_or("").split('|').filter(|p| !p.is_empty()).collect();
            let x = if folders.is_empty() { r } else { auto(r) };
            folders.into_iter().fold(x, |x, p| x.fix(setting_fix("win.search_exclude", Some(p)))).ps("Get-Service WSearch", false)
        }
        // Advice only: never an exclusion.
        "os.defender.dev_load" => r.ps(
            r#"Get-CimInstance Win32_Process -Filter "Name='MsMpEng.exe'" | Select-Object KernelModeTime, UserModeTime, CreationDate"#,
            false,
        ),
        // Read-only: what the browsers' disk caches take; the browser's own settings clear them.
        "sw.browser.bloat" if win => r.ps(
            r#"Get-ChildItem -Directory -ErrorAction SilentlyContinue "$env:LOCALAPPDATA\Google\Chrome\User Data\*\Cache", "$env:LOCALAPPDATA\Microsoft\Edge\User Data\*\Cache", "$env:LOCALAPPDATA\Mozilla\Firefox\Profiles\*\cache2" | ForEach-Object { [pscustomobject]@{ Folder = $_.FullName; MB = [math]::Round((Get-ChildItem -Recurse -File -Force $_.FullName -ErrorAction SilentlyContinue | Measure-Object Length -Sum).Sum / 1MB) } }"#,
            false,
        ),
        "sw.browser.bloat" if mac => {
            r.sh("du -sh ~/Library/Caches/Google/Chrome/*/Cache ~/Library/Caches/Firefox/Profiles/*/cache2 2>/dev/null", false)
        }
        "sw.browser.bloat" => r.sh("du -sh ~/.cache/google-chrome/*/Cache ~/.cache/chromium/*/Cache ~/.cache/mozilla/firefox/*/cache2 2>/dev/null", false),
        // sw.browser.notifications: the browser's notification settings page.
        _ => match notifications_page(ev(f, "browser"), family) {
            Some(c) if win => r.ps(c, false),
            Some(c) => r.sh(c, false),
            // No browser named: macOS's own notification settings (a browser can be turned off there).
            None if mac => r.sh("open x-apple.systempreferences:com.apple.Notifications-Settings.extension", false),
            None => r.open("apps"),
        },
    }
}

/// The command that opens a browser's notification settings (the `browser`
/// evidence of `sw.browser.notifications`).
fn notifications_page(browser: Option<&str>, family: OsFamily) -> Option<&'static str> {
    Some(match (browser?, family) {
        ("Chrome", OsFamily::Linux) => "google-chrome chrome://settings/content/notifications",
        ("Chromium", OsFamily::Linux) => "chromium chrome://settings/content/notifications",
        ("Edge", OsFamily::Linux) => "microsoft-edge edge://settings/content/notifications",
        ("Brave", OsFamily::Linux) => "brave-browser brave://settings/content/notifications",
        ("Firefox", OsFamily::Linux) => "firefox about:preferences#privacy",
        ("Chrome", OsFamily::MacOS) => "open -a 'Google Chrome' chrome://settings/content/notifications",
        ("Chromium", OsFamily::MacOS) => "open -a Chromium chrome://settings/content/notifications",
        ("Edge", OsFamily::MacOS) => "open -a 'Microsoft Edge' edge://settings/content/notifications",
        ("Brave", OsFamily::MacOS) => "open -a 'Brave Browser' brave://settings/content/notifications",
        ("Firefox", OsFamily::MacOS) => "open -a Firefox about:preferences#privacy",
        ("Chrome", _) => "Start-Process chrome chrome://settings/content/notifications",
        ("Edge", _) => "Start-Process msedge edge://settings/content/notifications",
        ("Brave", _) => "Start-Process brave brave://settings/content/notifications",
        ("Firefox", _) => "Start-Process firefox about:preferences#privacy",
        _ => return None,
    })
}

/// A PowerShell single-quoted string literal.
pub fn ps_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

struct R {
    r: Remediation,
    key: String,
}

impl R {
    fn new(tier: Tier, check_id: &str) -> Self {
        let key = format!("rem.{check_id}");
        Self { r: Remediation::new(tier).text(key.clone()), key }
    }

    /// `rem.<x>` for a finding whose summary is `sum.<x>`, with the summary's args.
    fn from_summary(tier: Tier, f: &Finding) -> Option<Self> {
        let m = f.summary_key.as_ref()?;
        let key = format!("rem.{}", m.key.strip_prefix("sum.")?);
        let r = Remediation { tier, steps: vec![Step::Text { key: key.clone(), args: m.args.clone() }] };
        Some(Self { r, key })
    }

    /// Uses `rem.<check id>.<variant>` instead of the plain sentence.
    fn variant(mut self, v: &str) -> Self {
        let key = format!("{}.{v}", self.key);
        if let Some(Step::Text { key: k, .. }) = self.r.steps.first_mut() {
            *k = key;
        }
        self
    }

    fn arg(mut self, name: &str, value: &str) -> Self {
        if let Some(Step::Text { args, .. }) = self.r.steps.first_mut() {
            args.insert(name.into(), value.into());
        }
        self
    }

    fn fix(mut self, f: FixRef) -> Self {
        self.r = self.r.fix(f);
        self
    }

    fn setting(self, id: &str) -> Self {
        self.fix(setting_fix(id, None))
    }

    /// The fix that plans every still-undone member of `id`'s group at once.
    fn group(self, id: &str) -> Self {
        self.fix(setting_fix(id, None).arg("group", "1"))
    }

    /// The catalogue settings this finding still needs, see [`pending_settings`].
    fn settings_of(mut self, f: &Finding, check_id: &str) -> Self {
        let pending = pending_settings(f, check_id);
        // Settings that only clear together: the first button does them all.
        // With one left, its own button is the whole fix.
        if pending.len() > 1
            && let Some(first) = pending.first().filter(|s| profiles::group_of(s.id).is_some())
        {
            self.r = self.r.fix(setting_fix(first.id, None).arg("group", "1"));
        }
        for s in pending {
            self.r = self.r.fix(setting_fix(s.id, None));
        }
        self
    }

    fn open(mut self, target: &str) -> Self {
        self.r = self.r.open(target);
        self
    }

    fn ps(mut self, text: impl Into<String>, admin: bool) -> Self {
        self.r = self.r.command("powershell", text, admin);
        self
    }

    fn sh(mut self, text: impl Into<String>, admin: bool) -> Self {
        self.r = self.r.command("sh", text, admin);
        self
    }

    fn cmd(mut self, text: impl Into<String>, admin: bool) -> Self {
        self.r = self.r.command("cmd", text, admin);
        self
    }

    fn done(self) -> Option<Remediation> {
        Some(self.r)
    }
}

fn ev<'a>(f: &'a Finding, key: &str) -> Option<&'a str> {
    f.evidence.get(key).map(String::as_str).filter(|v| !v.is_empty())
}

/// Whether the finding's evidence shows `setting` needs no change, judged as
/// its check judges it. `None` when the evidence does not say.
fn already_done(f: &Finding, setting: &str) -> Option<bool> {
    let is = |key: &str, good: &[&str]| ev(f, key).map(|v| good.contains(&v.trim()));
    let not = |key: &str, bad: &[&str]| ev(f, key).map(|v| !bad.iter().any(|b| v.trim().eq_ignore_ascii_case(b)));
    let protocol_off = |name: &str| ev(f, "protocols")?.split("; ").find_map(|p| p.strip_prefix(name)?.strip_prefix('=')).map(|v| v == "0");
    match setting {
        "win.restrict_anonymous_sam" => not("RestrictAnonymousSAM", &["0"]),
        "win.restrict_anonymous" => not("RestrictAnonymous", &["0", "not set"]),
        "win.everyone_anonymous" => not("EveryoneIncludesAnonymous", &["1"]),
        "win.rc4_off" => is("rc4", &["0", "default (off)"]),
        "win.tls10_server" => protocol_off("TLS 1.0 Server"),
        "win.tls10_client" => protocol_off("TLS 1.0 Client"),
        "win.tls11_server" => protocol_off("TLS 1.1 Server"),
        "win.tls11_client" => protocol_off("TLS 1.1 Client"),
        "win.uac" => not("EnableLUA", &["0"]),
        "win.uac_consent" => not("ConsentPromptBehaviorAdmin", &["0"]),
        "win.uac_secure_desktop" => not("PromptOnSecureDesktop", &["0"]),
        "win.wake_lock_ac" => not("ac", &["0"]),
        "win.wake_lock_dc" => not("dc", &["0"]),
        "win.audit_process_creation" => match ev(f, "audit_process_creation") {
            Some("On") => Some(true),
            Some("Off") => Some(false),
            _ => None,
        },
        "win.audit_cmdline" => is("ProcessCreationIncludeCmdLine_Enabled", &["1"]),
        "win.ps_module_logging" => is("EnableModuleLogging", &["1"]),
        "win.ps_module_names" => ev(f, "ModuleNames").map(|v| v.split(',').any(|m| m.trim() == "*")),
        "win.cert_padding" => is("native", &["1"]),
        "win.cert_padding_wow" => is("wow6432node", &["1", "n/a"]),
        "win.smartscreen" => not("EnableSmartScreen_policy", &["0"]),
        "win.smartscreen_explorer" => not("SmartScreenEnabled", &["off"]),
        "win.rcg_on" => is("RestrictedRemoteAdministration", &["1"]),
        "win.rcg_type" => is("RestrictedRemoteAdministrationType", &["2", "3"]),
        _ => None,
    }
}

/// The catalogue settings linked to the check that this finding still needs:
/// the ones its evidence shows wrong first, then those it does not mention,
/// batchable ones first within each. Ones already right are left out.
fn pending_settings(f: &Finding, check_id: &str) -> Vec<&'static profiles::Setting> {
    // macOS settings share check ids but have their own table.
    let mut linked: Vec<_> = profiles::for_check(check_id).filter(|s| s.family != OsFamily::MacOS && !s.target.per_item()).collect();
    // A problem finding always has something left; if the evidence disagrees, offer them all.
    if linked.iter().any(|s| already_done(f, s.id) != Some(true)) {
        linked.retain(|s| already_done(f, s.id) != Some(true));
    }
    linked.sort_by_key(|s| (already_done(f, s.id).is_none(), !s.batch_safe(s.family), s.compat.is_some(), !s.batch));
    linked
}

/// The structured fix for one finding on this machine's platform, or `None`
/// when the table has nothing.
pub fn for_finding(f: &Finding) -> Option<Remediation> {
    for_finding_on(f, OsFamily::CURRENT)
}

/// The structured fix for a finding from `family`. macOS checks share ids
/// with Windows and Linux ones, so macOS has a table of its own; Windows and
/// Linux share one and tell their findings apart by evidence.
pub fn for_finding_on(f: &Finding, family: OsFamily) -> Option<Remediation> {
    if f.check_id.starts_with(AI_PREFIX) || f.check_id.starts_with(AI_NET_PREFIX) {
        return Some(ai(f, family));
    }
    if PER_CASE_CHECKS.contains(&f.check_id.as_str()) {
        return per_case(f, family).done();
    }
    match family {
        OsFamily::MacOS => macos::for_finding(f),
        _ => windows_linux(f, family),
    }
}

fn windows_linux(f: &Finding, family: OsFamily) -> Option<Remediation> {
    use Tier::{Auto, Guided, Manual};
    let id = f.check_id.as_str();
    let r = |tier| R::new(tier, id);
    if LINUX_ADVICE.contains(&id) {
        return R::from_summary(Manual, f)?.done();
    }
    if FIRMWARE_CHECKS.contains(&id) {
        let base = r(Guided).fix(FixRef::new(BITLOCKER_SUSPEND_ONCE)).open("firmware");
        return match id {
            "hw.tpm.present" | "hw.tpm.ready" => base.open("tpm").ps("Get-Tpm", true),
            "hw.boot.secure_boot" => base.ps("Confirm-SecureBootUEFI", true),
            // Converting the disk is only ever validated here, never run.
            "hw.boot.uefi" => base.cmd("mbr2gpt /validate /allowFullOS", true),
            "hw.dma.kernel_protection" => base.ps(r"Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard | Select-Object AvailableSecurityProperties", false),
            _ => base.open("defender_core_isolation").ps(r"Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard | Select-Object VirtualizationBasedSecurityStatus, SecurityServicesRunning", false),
        }
        .done();
    }
    match id {
        // ---------------------------------------------------------- hardware
        "hw.tpm.version" => r(Manual).open("tpm").ps("Get-Tpm | Select-Object ManufacturerVersion, SpecVersion", true).done(),
        "hw.boot.ca2023" => r(Manual)
            .open("updates")
            .ps("[System.Text.Encoding]::ASCII.GetString((Get-SecureBootUEFI db).bytes) -match 'Windows UEFI CA 2023'", true)
            .done(),
        "hw.vbs.hvci" => r(Guided).setting("win.hvci").open("defender_core_isolation").done(),
        "hw.vbs.credential_guard" => r(Manual)
            .open("group_policy")
            .cmd(r#"reg add "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" /v LsaCfgFlags /t REG_DWORD /d 1 /f"#, true)
            .done(),
        // Mitigations come with Windows and firmware updates; listing hotfixes showed nothing about them.
        "hw.cpu.speculation" => r(Manual).open("updates").done(),
        "hw.driver.blocklist" => r(Auto).settings_of(f, id).open("defender_core_isolation").done(),
        "hw.bios.info" => r(Manual).open("about").ps("Get-CimInstance Win32_BIOS | Select-Object Manufacturer, SMBIOSBIOSVersion, ReleaseDate", false).done(),
        "hw.privacy.camera" => r(Manual).open("privacy_camera").done().map(with_cmd_ps("Get-PnpDevice -Class Camera")),
        "hw.privacy.microphone" => r(Manual).open("privacy_microphone").done().map(with_cmd_ps("Get-PnpDevice -Class AudioEndpoint")),
        "hw.privacy.switches" => r(Manual).open("privacy_camera").open("privacy_microphone").done().map(with_cmd_ps("Get-PnpDevice -Class Camera, AudioEndpoint")),
        "hw.privacy.location" =>r(Manual).open("privacy_location").done().map(with_cmd_ps("Get-Service lfsvc")),
        "hw.usb.devices" | "hw.usb.storage_history" | "hw.usb.badusb" => {
            r(Manual).open("device_manager").ps("Get-PnpDevice -PresentOnly -Class USB, HIDClass, Keyboard", false).done()
        }
        // Informational: blocking USB storage is the devices crate's own undoable action.
        "hw.usb.storage_policy" => r(Guided).fix(FixRef::new("hw.usb.block_storage")).open("group_policy").done(),
        "hw.usb.autoplay" => r(Auto).settings_of(f, id).setting("win.autorun_drives").open("autoplay").cmd(r#"reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" /v NoDriveTypeAutoRun /t REG_DWORD /d 255 /f"#, true).done(),
        "hw.bluetooth.adapter" | "hw.bluetooth.paired" => r(Manual).open("bluetooth").ps("Get-PnpDevice -Class Bluetooth", false).done(),

        // ----------------------------------------------------------- updates
        "os.update.build" | "os.update.latest_age" | "os.update.pending" | "os.update.pending_security" => {
            r(Auto).fix(FixRef::new(OS_UPDATE_INSTALL)).open("updates").done()
        }
        "os.update.auto_updates" => r(Manual).open("updates_options").done().map(with_cmd_ps("Get-Service wuauserv, UsoSvc")),
        "os.update.reboot_pending" => r(Guided).open("restart_10min").open("restart_now").done().map(with_cmd_ps("Restart-Computer")),
        "os.lifecycle.support" => r(Manual).open("updates").ps("Get-ComputerInfo -Property OsName, OsVersion, OsBuildNumber", false).done(),

        // ---------------------------------------------------------- Defender
        "os.defender.antivirus" => r(Guided)
            .setting("win.defender_realtime")
            .open("defender_virus")
            .ps("Get-MpComputerStatus | Select-Object AMRunningMode, AntivirusEnabled, RealTimeProtectionEnabled", false)
            .done(),
        "os.defender.realtime" => r(Auto).settings_of(f, id).open("defender_settings").ps("Set-MpPreference -DisableRealtimeMonitoring $false", true).done(),
        "os.defender.tamper" => r(Guided).open("defender_settings").ps("Get-MpComputerStatus | Select-Object IsTamperProtected", false).done(),
        "os.defender.signatures" => r(Auto).fix(FixRef::new(DEFENDER_UPDATE)).open("defender_virus").ps("Update-MpSignature", true).done(),
        "os.defender.scan" => r(Auto).fix(FixRef::new(DEFENDER_SCAN)).open("defender_virus").ps("Start-MpScan -ScanType QuickScan", true).done(),
        "os.defender.pua" => r(Auto).settings_of(f, id).open("defender_app_browser").ps("Set-MpPreference -PUAProtection Enabled", true).done(),
        "os.defender.exclusions" => {
            let (Some(kind), Some(value)) = (ev(f, "kind"), ev(f, "value")) else {
                return r(Manual).open("defender_settings").ps("Get-MpPreference | Select-Object Exclusion*", true).done();
            };
            let (setting, list) = match kind {
                "extension" => ("win.defender_exclusion_extension", "ExclusionExtension"),
                "process" => ("win.defender_exclusion_process", "ExclusionProcess"),
                _ => ("win.defender_exclusion_path", "ExclusionPath"),
            };
            r(Auto)
                .arg("value", value)
                .fix(setting_fix(setting, Some(value)))
                .open("defender_settings")
                .ps(format!("Remove-MpPreference -{list} {}", ps_quote(value)), true)
                .done()
        }
        "os.defender.threats" => r(Auto).fix(FixRef::new(DEFENDER_REMOVE_THREATS)).open("defender_virus").ps("Remove-MpThreat", true).done(),
        // Checks in khandaq-os (posture-checks branch); the antivirus session owns the enable fixes.
        "os.defender.cfa" => r(Auto).settings_of(f, id).open("defender_virus").ps("Set-MpPreference -EnableControlledFolderAccess Enabled", true).done(),
        "os.defender.network_protection" => {
            r(Auto).settings_of(f, id).open("defender_app_browser").ps("Set-MpPreference -EnableNetworkProtection Enabled", true).done()
        }
        "av.persistence.targets" => r(Manual).open("app:protection").open("startup_apps").open("task_scheduler").done(),
        // The antivirus session owns the enable fixes for these two ids.
        "os.legacy.schannel" => r(Guided).settings_of(f, id).open("group_policy").done().map(with_cmd(
            r#"reg query "HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols" /s"#,
        )),
        // Only SEHOP has a single-value fix; offered when SEHOP is what is off.
        "os.hardening.exploit_protection" if ev(f, "sehop_disabled") == Some("1") => r(Guided)
            .setting("win.sehop")
            .open("defender_app_browser")
            .ps("Set-ProcessMitigation -System -Enable DEP, SEHOP, CFG, BottomUp", true)
            .done(),
        "os.hardening.exploit_protection" => r(Manual)
            .open("defender_app_browser")
            .ps("Set-ProcessMitigation -System -Enable DEP, SEHOP, CFG, BottomUp", true)
            .cmd("bcdedit /set {current} nx OptIn", true)
            .done(),
        "os.inventory.wsl" => r(Manual).ps("wsl --list --verbose", false).done(),
        "os.update.blacklotus" => r(Manual)
            .open("updates")
            .ps("[System.Text.Encoding]::ASCII.GetString((Get-SecureBootUEFI dbx).bytes) -match 'Microsoft Windows Production PCA 2011'", true)
            .done(),
        "os.privacy.recall" => r(Auto).settings_of(f, id).ps("Get-WindowsOptionalFeature -Online -FeatureName Recall", true).done(),
        "av.folder_access" => r(Auto).fix(FixRef::new("av.folder_access.allow")).open("defender_virus").done(),
        "av.defender.detections" => r(Manual).open("defender_virus").ps("Get-MpThreatDetection | Select-Object -First 20", true).done(),

        // --------------------------------------------------------- BitLocker
        "os.bitlocker.os_volume" => {
            if ev(f, "protection_status") == Some("0") && ev(f, "conversion_status") == Some("fully encrypted") {
                return r(Auto).variant("resume").fix(FixRef::new(BITLOCKER_RESUME)).ps("Resume-BitLocker -MountPoint $env:SystemDrive", true).done();
            }
            if f.summary.contains("feature is not installed") {
                return r(Manual).variant("server").ps("Install-WindowsFeature BitLocker -IncludeAllSubFeature -IncludeManagementTools", true).done();
            }
            // Turning encryption on is the Windows wizard, which makes the
            // person save the recovery key before it starts.
            r(Guided).open("bitlocker").cmd("manage-bde -status %SystemDrive%", true).done()
        }

        // --------------------------------------------------------- hardening
        "os.hardening.smb1" | "os.hardening.powershell_v2" | "os.hardening.netfx3" | "os.browser.ie11" => {
            r(Auto).settings_of(f, id).open("windows_features").ps(feature_cmd(id), true).done()
        }
        "os.hardening.uac" => r(Auto).settings_of(f, id).open("uac").done(),
        "os.hardening.wdigest" | "os.hardening.llmnr" | "os.hardening.autorun" | "os.hardening.smartscreen" | "os.hardening.ps_scriptblock_logging"
        | "os.hardening.netbios" => {
            let mut x = r(Auto).settings_of(f, id);
            if id == "os.hardening.smartscreen" {
                x = x.open("defender_app_browser");
            } else {
                x = x.open("group_policy");
            }
            match pending_settings(f, id).first() {
                Some(s) if matches!(s.target, Target::RegistryEachSubkey { .. }) => x.ps(s.change(None), true).done(),
                Some(s) => x.cmd(s.change(None), true).done(),
                None => x.done(),
            }
        }
        "os.hardening.lsa_protection" => r(Guided)
            .ps("Get-WinEvent -LogName Microsoft-Windows-CodeIntegrity/Operational -MaxEvents 50 | Where-Object { $_.Id -in 3033, 3063, 3065, 3066 }", true)
            .setting("win.lsa_ppl")
            .done(),
        "os.hardening.process_cmdline_audit" => r(Auto)
            .settings_of(f, id)
            .open("group_policy")
            .done()
            .map(with_first_fix_cmd(f, id)),
        "os.hardening.ps_module_logging" => r(Auto).settings_of(f, id).open("group_policy").done().map(with_first_fix_cmd(f, id)),
        "os.hardening.ps_transcription" => r(Guided)
            .settings_of(f, id)
            .open("group_policy")
            .cmd(r#"reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription" /v EnableTranscripting /t REG_DWORD /d 1 /f"#, true)
            .done(),
        // A personal PC: Smart App Control is the only choice there.
        "os.appcontrol.enforced" if ev(f, "managed") == Some("false") => r(Manual).variant("home").open("defender_app_browser").done(),
        "os.hardening.ps_clm" | "os.appcontrol.enforced" => r(Manual)
            .open("defender_app_browser")
            .open("group_policy")
            .ps(r"Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard | Select-Object CodeIntegrityPolicyEnforcementStatus, UsermodeCodeIntegrityPolicyEnforcementStatus", false)
            .done(),
        "os.hardening.remote_credential_guard" => r(Guided)
            .settings_of(f, id)
            .open("group_policy")
            .done()
            .map(with_first_fix_cmd(f, id)),
        // Per user: the commands name that user's hive. HKCU would reach whoever runs them.
        "os.office.macros" => match ev(f, "sid").filter(|s| is_user_sid(s)) {
            Some(sid) => ["Word", "Excel"]
                .iter()
                .fold(r(Guided).fix(setting_fix("win.office_macros", Some(sid))).open("group_policy"), |x, app| {
                    x.cmd(format!(r#"reg add "HKU\{sid}\Software\Policies\Microsoft\Office\16.0\{app}\Security" /v blockcontentexecutionfrominternet /t REG_DWORD /d 1 /f"#), true)
                })
                .done(),
            None => r(Manual).open("group_policy").done(),
        },
        // Attack surface reduction rules: audit first, block once the audit log is quiet.
        // The command is the next step's own: AuditMode first, Enabled (block) once audited.
        "os.office.macro_win32_api" => match ev(f, "action") {
            Some("audit" | "warn") => r(Guided).setting("win.asr_win32_block").open("defender_virus").ps(setting_cmd("win.asr_win32_block"), true),
            _ => r(Auto)
                .setting("win.asr_win32_audit")
                .setting("win.asr_win32_block")
                .open("defender_virus")
                .ps(setting_cmd("win.asr_win32_audit"), true),
        }
        .done(),
        "os.asr.rules" => if asr_audit_done(f) {
            r(Guided).setting("win.asr_office_block").open("defender_virus").ps(setting_cmd("win.asr_office_block"), true)
        } else {
            r(Auto)
                .setting("win.asr_office_audit")
                .setting("win.asr_office_block")
                .open("defender_virus")
                .ps(setting_cmd("win.asr_office_audit"), true)
        }
        .done(),
        "os.browser.policy" => {
            let group = if ev(f, "subject") == Some("Google Chrome") { "win.chrome_safe_browsing" } else { "win.edge_smartscreen" };
            r(Guided).group(group).open("defender_app_browser").done()
        }
        "sw.browser.safebrowsing" => r(Manual)
            .open("defender_app_browser")
            .cmd(r#"reg add "HKLM\SOFTWARE\Policies\Microsoft\Edge" /v SmartScreenEnabled /t REG_DWORD /d 1 /f"#, true)
            .done(),
        // ----------------------------------------------------------- storage
        // Only the operating system's own cleanup, run or switched on by a person; Al-Khandaq deletes nothing.
        "os.storage.free_space" if family == OsFamily::Linux => {
            r(Manual).sh("df -h / && sudo du -xh --max-depth=1 / 2>/dev/null | sort -h | tail -n 15", true).done()
        }
        "os.storage.free_space" | "os.storage.caches" if family != OsFamily::Linux => r(Manual).cmd("cleanmgr", false).done(),
        "os.storage.caches" => {
            let x = r(Manual).sh("sudo du -sh /tmp /var/tmp /var/cache /var/log/journal 2>/dev/null", true);
            let x = if ev(f, "apt_cache").is_some() { x.sh("sudo apt-get clean", true) } else { x };
            let x = if ev(f, "dnf_cache").is_some() { x.sh("sudo dnf clean packages", true) } else { x };
            if ev(f, "journal").is_some() { x.sh("sudo journalctl --vacuum-size=500M", true) } else { x }.done()
        }
        "os.storage.auto_cleanup" if family == OsFamily::Linux => {
            let x = R::from_summary(Manual, f)?;
            match f.summary_key.as_ref().map(|m| m.key.as_str()) {
                Some("sum.os.storage.auto_cleanup.journal_large") => x.sh("grep -rh SystemMaxUse /etc/systemd/journald.conf /etc/systemd/journald.conf.d/ 2>/dev/null", false),
                _ => x.sh("sudo systemctl enable --now systemd-tmpfiles-clean.timer", true),
            }
            .done()
        }
        "os.storage.auto_cleanup" if ev(f, "policy") == Some("0") => r(Manual).variant("policy").open("group_policy").done(),
        "os.storage.auto_cleanup" => {
            let sids: Vec<&str> = ev(f, "user_sids").unwrap_or("").split(',').filter(|s| is_user_sid(s)).collect();
            let x = r(if sids.is_empty() { Guided } else { Auto })
                .ps(r"Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\StorageSense\Parameters\StoragePolicy' -Name 01", false);
            sids.into_iter().fold(x, |x, sid| x.fix(setting_fix("win.storage_sense", Some(sid)))).done()
        }
        "os.backup.recent" => {
            let x = if ev(f, "variant") == Some("sync_only") { r(Manual).variant("sync_only") } else { r(Manual) };
            x.open("backup").ps("Get-ComputerRestorePoint", true).done()
        }
        "os.backup.restore_points" => r(Manual)
            .open("about")
            .ps(r#"Enable-ComputerRestore -Drive "$env:SystemDrive\"; Checkpoint-Computer -Description "Al-Khandaq" -RestorePointType MODIFY_SETTINGS"#, true)
            .done(),
        "os.identity.password_manager" => r(Manual).open("apps").cmd("winget search --tag password-manager", false).done(),
        "os.device.find_my_device" => r(Manual).open("find_my_device").done(),

        // ---------------------------------------------------------- accounts
        "os.accounts.guest" => r(Auto).settings_of(f, id).open("local_users").ps("Get-LocalUser | Where-Object { $_.SID -like '*-501' } | Disable-LocalUser", true).done(),
        "os.accounts.builtin_admin" => r(Guided)
            .settings_of(f, id)
            .open("local_users")
            .ps("Get-LocalUser | Where-Object { $_.SID -like '*-500' } | Disable-LocalUser", true)
            .done(),
        "os.accounts.admins" => {
            let x = r(Manual).open("local_users");
            match ev(f, "sid") {
                Some(sid) => x.ps(format!("Remove-LocalGroupMember -SID S-1-5-32-544 -Member {}", ps_quote(sid)), true).done(),
                None => x.ps("Get-LocalGroupMember -SID S-1-5-32-544", false).done(),
            }
        }
        "os.accounts.no_password" => match ev(f, "account") {
            Some(a) => r(Guided).fix(setting_fix("win.account_password_required", Some(a))),
            None => r(Guided),
        }
        .open("local_users")
        .open("signin_options")
        .done(),
        "os.accounts.laps" => r(Manual).open("group_policy").ps("Get-LapsDiagnostics", true).done(),

        // ---------------------------------------------------------- identity
        // The Linux check (GNOME) shares the id; its evidence tells them apart.
        "os.identity.screen_lock" if f.evidence.contains_key("lock_enabled") => r(Manual)
            .variant("gnome")
            .sh("gsettings set org.gnome.desktop.screensaver lock-enabled true && gsettings set org.gnome.desktop.session idle-delay 300", false)
            .done(),
        "os.identity.screen_lock" => r(Auto).settings_of(f, id).open("signin_options").done(),
        "os.identity.sleep_lock" => r(Auto)
            .settings_of(f, id)
            .open("signin_options")
            .cmd("powercfg /SETACVALUEINDEX SCHEME_CURRENT SUB_NONE CONSOLELOCK 1 && powercfg /SETDCVALUEINDEX SCHEME_CURRENT SUB_NONE CONSOLELOCK 1", false)
            .done(),
        "os.identity.autologon" => {
            let x = match ev(f, "variant") {
                Some("leftover") => r(Guided).variant("leftover").setting("win.autologon_password"),
                Some("plaintext") => r(Guided).group("win.autologon_off"),
                _ => r(Guided).setting("win.autologon_off"),
            };
            x.open("signin_options")
                .cmd(r#"reg delete "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultPassword /f"#, true)
                .done()
        }
        "os.identity.password_policy" => match ev(f, "variant") {
            Some("length") => r(Manual).variant("length").open("group_policy").cmd("net accounts /minpwlen:14", true).done(),
            _ => r(Manual).variant("lockout").open("group_policy").cmd("net accounts /lockoutthreshold:10 /lockoutduration:15 /lockoutwindow:15", true).done(),
        },
        "os.identity.hello" => r(Manual).open("signin_options").done().map(with_cmd_ps("Start-Process ms-settings:signinoptions")),
        "os.identity.online_account" => r(Manual).open("signin_options").done().map(with_cmd_ps("Start-Process ms-settings:signinoptions")),
        "os.identity.cached_logons" => r(Auto).settings_of(f, id).open("group_policy").done().map(with_first_fix_cmd(f, id)),
        // One sentence per finding (TLS version, .NET switch, Kerberos type, cipher, protector),
        // or the check's general sentence when the finding has no summary key.
        "os.crypto.tls13" | "os.crypto.dotnet_tls" | "os.crypto.kerberos_etypes" => {
            R::from_summary(Manual, f).unwrap_or_else(|| r(Manual)).open("group_policy").done()
        }
        "os.bitlocker.method" | "os.bitlocker.protectors" => R::from_summary(Manual, f)
            .unwrap_or_else(|| r(Manual))
            .open("bitlocker")
            // Not `-protectors -get`: that prints the recovery password on screen.
            .cmd("manage-bde -status %SystemDrive%", true)
            .done(),
        "os.ssh.user_keys" => {
            let x = R::from_summary(Manual, f).unwrap_or_else(|| r(Manual));
            if family == OsFamily::Linux { x.sh("ls -l ~/.ssh", false) } else { x.ps(r"Get-ChildItem $env:USERPROFILE\.ssh", false) }.done()
        }
        // Both halves can be set; offer only the ones this finding shows, so no button is already done.
        "os.identity.always_install_elevated" => {
            let x = if ev(f, "machine").is_none_or(|m| m == "1") { r(Auto).setting("win.always_install_elevated") } else { r(Guided) };
            ev(f, "user_sids").unwrap_or("").split(',').filter(|s| is_user_sid(s)).fold(x, |x, sid| x.fix(setting_fix("win.always_install_elevated_user", Some(sid))))
            }
            .open("group_policy")
            .cmd(r#"reg add "HKCU\SOFTWARE\Policies\Microsoft\Windows\Installer" /v AlwaysInstallElevated /t REG_DWORD /d 0 /f"#, false)
            .done(),
        "os.identity.no_lm_hash" | "os.identity.restrict_anonymous" | "os.legacy.cert_padding" => {
            r(Auto).settings_of(f, id).open("group_policy").done().map(with_first_fix_cmd(f, id))
        }
        "os.identity.unattend" => {
            let x = r(Manual);
            match ev(f, "path").filter(|p| p.ends_with(".xml") || p.ends_with(".inf") || p.ends_with("setupinfo")) {
                Some(p) => x.arg("path", p).ps(format!("Remove-Item -LiteralPath {}", ps_quote(p)), true).done(),
                None => x.ps(r"Get-ChildItem $env:SystemRoot\Panther, $env:SystemRoot\System32\Sysprep -Include *.xml, *.inf -Recurse -ErrorAction SilentlyContinue", true).done(),
            }
        }
        "os.identity.hidden_accounts" => {
            let x = match ev(f, "account") {
                Some(a) => r(Guided).fix(setting_fix("win.hidden_account_show", Some(a))),
                None => r(Manual),
            }
            .open("local_users");
            match ev(f, "sid").filter(|s| s.starts_with("S-1-5-21-") && s.bytes().all(|b| b.is_ascii_digit() || b == b'-' || b == b'S')) {
                Some(sid) => x.ps(format!("Get-LocalUser -SID {sid} | Select-Object Name, Enabled, LastLogon, Description"), false).done(),
                None => x.ps("Get-LocalUser | Select-Object Name, Enabled, LastLogon, SID", false).done(),
            }
        }

        // ------------------------------------------------------- persistence
        "os.persistence.run_keys" | "os.persistence.startup_folders" => {
            r(Manual).open("startup_apps").ps("Get-CimInstance Win32_StartupCommand | Select-Object Name, Command, Location, User", false).done()
        }
        "os.persistence.scheduled_tasks" => r(Manual).open("task_scheduler").ps("Get-ScheduledTask | Where-Object State -ne Disabled | Select-Object TaskPath, TaskName", false).done(),
        "os.persistence.services" => {
            r(Manual).open("services").ps("Get-CimInstance Win32_Service | Where-Object StartMode -eq Auto | Select-Object Name, PathName, StartName", false).done()
        }
        "os.persistence.ifeo" => {
            let x = r(Manual).open("event_viewer");
            match ev(f, "location").and_then(|l| l.strip_prefix(r"HKLM\")).filter(|l| safe_reg_path(l)) {
                Some(key) if key.contains("Image File Execution Options") => x.cmd(format!(r#"reg delete "HKLM\{key}" /v Debugger /f"#), true).done(),
                Some(key) => x.cmd(format!(r#"reg delete "HKLM\{key}" /v MonitorProcess /f"#), true).done(),
                None => x.cmd(r#"reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options" /s /v Debugger"#, false).done(),
            }
        }
        "os.persistence.appinit_dlls" => r(Guided)
            .settings_of(f, id)
            .cmd(r#"reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows" /v AppInit_DLLs"#, false)
            .done(),
        "os.persistence.winlogon" => r(Manual)
            .cmd(r#"reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v Userinit /t REG_SZ /d "C:\Windows\system32\userinit.exe," /f"#, true)
            .cmd(r#"reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v Shell /t REG_SZ /d explorer.exe /f"#, true)
            .done(),
        "os.persistence.com_hijack" => {
            let x = r(Manual);
            match ev(f, "entry").filter(|c| is_clsid(c)) {
                Some(clsid) => x.cmd(format!(r#"reg delete "HKCU\Software\Classes\CLSID\{clsid}" /f"#), false).done(),
                None => x.cmd(r#"reg query "HKCU\Software\Classes\CLSID" /s /v """#, false).done(),
            }
        }
        "os.persistence.lsa_packages" => r(Manual)
            .open("event_viewer")
            .ps(r"Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Control\Lsa | Select-Object 'Security Packages', 'Authentication Packages', 'Notification Packages'", false)
            .done(),
        "os.persistence.netsh_helpers" => r(Manual).cmd(r#"reg query "HKLM\SOFTWARE\Microsoft\NetSh""#, false).done(),
        "os.persistence.print_monitors" => r(Manual).open("services").cmd(r#"reg query "HKLM\SYSTEM\CurrentControlSet\Control\Print\Monitors" /s /v Driver"#, false).done(),
        "os.persistence.wmi_consumers" => {
            r(Manual).open("event_viewer").ps(r"Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer", true).done()
        }

        // ------------------------------------------------------------- Linux
        "os.identity.faillock" => r(Manual).sh("sudo pam-auth-update --enable faillock", true).done(),
        "os.identity.password_ageing" => r(Manual).sh("sudoedit /etc/login.defs", true).done(),
        "os.identity.docker_group" => r(Manual).sh("getent group docker lxd", false).done(),
        "os.persistence.authorized_keys" => r(Manual).sh("chmod 600 ~/.ssh/authorized_keys && ssh-keygen -lf ~/.ssh/authorized_keys", false).done(),
        "os.persistence.ld_preload" => r(Manual).sh("cat /etc/ld.so.preload && dpkg -S $(cat /etc/ld.so.preload)", true).done(),
        "os.persistence.shell_profiles" => r(Manual).sh("dpkg -S /etc/profile.d/*", false).done(),
        "os.persistence.udev_rules" => r(Manual).sh("ls -l /etc/udev/rules.d/ && dpkg -S /etc/udev/rules.d/*", false).done(),
        "os.persistence.pam_modules" => r(Manual).sh("grep -rn 'pam_' /etc/pam.d/ && sudo debsums -s libpam-modules", true).done(),
        "os.hardening.core_dumps" => r(Auto).settings_of(f, id).sh("echo 'fs.suid_dumpable = 0' | sudo tee /etc/sysctl.d/60-khandaq-coredump.conf && sudo sysctl --system", true).done(),
        "os.hardening.suid_files" => r(Manual).sh("find / -xdev -perm /6000 -type f -exec ls -l {} + 2>/dev/null", true).done(),
        "os.hardening.world_writable" => r(Manual).sh("find / -xdev -type d -perm -0002 ! -perm -1000 -exec ls -ld {} + 2>/dev/null", true).done(),
        "os.hardening.tmp_mount" => r(Manual).sh("sudo systemctl enable tmp.mount && findmnt /tmp", true).done(),
        "os.hardening.yama" => r(Guided).settings_of(f, id).sh("echo 'kernel.yama.ptrace_scope = 1' | sudo tee /etc/sysctl.d/10-ptrace.conf && sudo sysctl --system", true).done(),
        // The sentence names the setting and its value (`{key}`, `{target}`).
        "os.hardening.sysctl" => {
            let x = r(Manual);
            match f.summary_key.as_ref() {
                Some(m) => m.args.iter().fold(x, |x, (k, v)| x.arg(k, v)).done(),
                None => x.done(),
            }
        }
        "os.update.apt_keys" => r(Manual).sh("apt-key list 2>/dev/null; grep -rn 'trusted=yes' /etc/apt/sources.list /etc/apt/sources.list.d/", false).done(),

        // --------------------------------------------- domain controllers (GPO)
        "os.dc.ldap_signing" => r(Guided)
            .settings_of(f, id)
            .open("group_policy")
            .cmd(r#"reg add "HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Parameters" /v LDAPServerIntegrity /t REG_DWORD /d 2 /f"#, true)
            .done(),
        // On a domain controller the Default Domain Controllers Policy is the
        // place; the local fix is offered after it.
        "os.dc.ntlmv1" | "os.dc.smb_signing" | "os.dc.print_spooler" => r(Manual).open("group_policy").settings_of(f, id).done().map(with_first_fix_cmd(f, id)),

        // ----------------------------------------------------------- network
        "net.firewall.profiles" => {
            let x = r(Auto);
            let x = match ev(f, "profile").map(str::to_ascii_lowercase).as_deref() {
                Some(p @ ("domain" | "private" | "public")) => x.setting(&format!("win.fw_{p}")),
                _ => x.settings_of(f, id),
            };
            x.open("defender_firewall").ps("Set-NetFirewallProfile -All -Enabled True -DefaultInboundAction Block", true).done()
        }
        "net.firewall.remote_rules" => {
            let group = ev(f, "group").and_then(|g| FIREWALL_GROUPS.iter().find(|(n, _)| *n == g)).map(|(_, rid)| *rid);
            match group {
                Some(rid) => r(Auto)
                    .setting(&format!("win.fw_group_{rid}"))
                    .open("firewall_advanced")
                    .ps(format!("Get-NetFirewallRule -Group '@FirewallAPI.dll,-{rid}' -Direction Inbound | Disable-NetFirewallRule"), true)
                    .done(),
                None => r(Manual).variant("custom").open("firewall_advanced").ps("Get-NetFirewallRule -Direction Inbound -Enabled True -Action Allow | Select-Object Name, DisplayName", false).done(),
            }
        }
        "net.ports.listening" => {
            let smb = matches!(ev(f, "port"), Some("tcp/445" | "tcp/139"));
            let x = if smb { r(Manual).variant("smb") } else { r(Manual) }.open("firewall_advanced");
            match ev(f, "port").and_then(|p| p.split('/').nth(1)).filter(|p| p.bytes().all(|b| b.is_ascii_digit())) {
                Some(port) => x.ps(format!("Get-NetTCPConnection -State Listen -LocalPort {port} | Select-Object LocalAddress, OwningProcess"), false).done(),
                None => x.ps("Get-NetTCPConnection -State Listen | Select-Object LocalAddress, LocalPort, OwningProcess", false).done(),
            }
        }
        "net.remote.rdp" => {
            // A group fix also changes a Group Policy value that overrides the local one.
            let x = if ev(f, "nla_required") == Some("false") { r(Guided).group("win.rdp_nla") } else { r(Guided).variant("off") };
            x.group("win.rdp_off").open("remote_desktop").done()
        }
        "net.remote.services" => {
            let svc = ev(f, "service");
            let setting = svc.and_then(|n| profiles::SETTINGS.iter().find(|s| matches!(s.target, Target::Service { name } if name.eq_ignore_ascii_case(n))));
            let x = match setting {
                Some(s) => r(Auto).setting(s.id),
                None => r(Manual),
            };
            match svc.filter(|n| n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')) {
                Some(n) => x.open("services").ps(format!("Stop-Service {n}; Set-Service {n} -StartupType Disabled"), true).done(),
                None => x.open("services").done(),
            }
        }
        "net.remote.assistance" => r(Auto).settings_of(f, id).open("remote_settings").done(),
        "net.remote.smb_shares" => r(Manual).open("shared_folders").ps("Get-SmbShare | Where-Object Special -eq $false", false).done(),
        "net.wifi.encryption" => r(Manual).open("wifi").cmd("netsh wlan show interfaces", false).done(),
        "net.wifi.open_profiles" => {
            match ev(f, "profile") {
                // Manual connect only lowers the severity; forgetting is what clears the finding.
                Some(p) => {
                    let x = r(Guided).variant("forget").arg("profile", p).fix(setting_fix("win.wifi_forget", Some(p)));
                    let name = p.replace('"', "");
                    // Already manual: that step would change nothing.
                    if ev(f, "auto_connect") == Some("false") {
                        x.open("wifi").cmd(format!(r#"netsh wlan delete profile name="{name}""#), true).done()
                    } else {
                        x.fix(setting_fix("win.wifi_manual", Some(p))).open("wifi").cmd(format!(r#"netsh wlan set profileparameter name="{name}" connectionmode=manual"#), true).done()
                    }
                }
                None => r(Auto).open("wifi").done(),
            }
        }
        "net.router.upnp" => r(Manual).open("network_connections").done(),
        "net.dns.dhcp" => r(Manual).open("network_connections").ps("Get-DnsClientServerAddress -AddressFamily IPv4", false).done(),
        "net.dns.servers" => r(Manual).open("network_connections").ps("Get-DnsClientServerAddress -AddressFamily IPv4", false).done(),
        "net.proxy.settings" => match (ev(f, "source"), ev(f, "sid")) {
            (Some("WinHTTP"), _) => r(Guided).variant("winhttp").setting("win.winhttp_proxy").cmd("netsh winhttp reset proxy", true).done(),
            (_, Some(sid)) if f.evidence.contains_key("pac_url") && is_user_sid(sid) => r(Guided).variant("pac").fix(setting_fix("win.user_pac", Some(sid))).open("proxy").done(),
            (_, Some(sid)) if f.evidence.contains_key("proxy") => {
                r(Guided).fix(setting_fix("win.user_proxy", Some(sid))).open("proxy").done()
            }
            _ => r(Manual).open("proxy").done().map(with_cmd(r#"reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings""#)),
        },
        "net.hosts.redirects" => {
            if f.evidence.contains_key("database_path") {
                return r(Manual)
                    .variant("database_path")
                    .cmd(r#"reg add "HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters" /v DataBasePath /t REG_EXPAND_SZ /d "%SystemRoot%\System32\drivers\etc" /f"#, true)
                    .done();
            }
            r(Guided).setting("win.hosts").cmd(r"notepad %SystemRoot%\System32\drivers\etc\hosts", true).done()
        }
        "net.certs.roots" => {
            let machine = ev(f, "store") == Some(r"LocalMachine\Root");
            match ev(f, "thumbprint").filter(|t| machine && is_thumbprint(t)) {
                Some(t) => r(Guided)
                    .fix(setting_fix("win.root_cert", Some(t)))
                    .open("certificates_machine")
                    .ps(format!(r"Export-Certificate -Cert Cert:\LocalMachine\Root\{t} -FilePath $env:USERPROFILE\Desktop\{t}.cer; Remove-Item Cert:\LocalMachine\Root\{t}"), true)
                    .done(),
                None => r(Manual).variant("user").open("certificates_user").ps(r"Get-ChildItem Cert:\CurrentUser\Root | Select-Object Subject, Thumbprint, NotBefore", false).done(),
            }
        }

        // ---------------------------------------------------------- software
        "sw.inventory" | "sw.eol" => r(Manual).open("apps").cmd("winget list", false).done(),
        "sw.vuln.kev" | "sw.vuln.osv" | "sw.winget.upgrades" | "sw.updates" => r(Manual).open("apps").cmd("winget upgrade --all", false).done(),
        // A program with known CVEs: its own winget upgrade when the id is known.
        "sw.vuln.apps" => match ev(f, "winget_id").filter(|id| is_winget_id(id)) {
            Some(id) => r(Guided).fix(FixRef::new(PACKAGE_UPGRADE).arg("package", id)).open("apps").cmd(format!("winget upgrade --id {id} --exact"), false).done(),
            None => r(Manual).variant("manual").open("apps").done(),
        },
        // A listed driver. The steps depend on what the check found on this
        // machine: only what is still to do is offered.
        "sw.drivers.vulnerable" => vulnerable_driver(f),
        "sw.browser.extensions" => match (extensions_page(ev(f, "browser"), family), family) {
            (Some(c), OsFamily::Linux) => r(Manual).sh(c, false).done(),
            (Some(c), _) => r(Manual).ps(c, false).done(),
            // No browser named: no page to open, so point at the installed programs.
            (None, _) => r(Manual).open("apps").done(),
        },
        "sw.remote.installed" => remote_tool(f),
        // A log left behind by an uninstalled app: nothing to close, only a file to review and delete.
        "sw.remote.sessions" if ev(f, "app_installed") == Some("false") => r(Manual).variant("leftover").done(),
        "sw.remote.sessions" => r(Manual).open("apps").done(),

        // ------------------------------------------------- the app's own AV
        "av.scan.detections" | "av.quarantine.items" | "av.rules.status" | "av.content.age" => r(Manual).open("app:protection").open("defender_virus").done(),
        // Behaviour detections (monitor events): review, and for ransomware raise Controlled folder access.
        "av.behaviour" => r(Guided)
            .settings_of(f, "os.defender.cfa")
            .open("app:protection")
            .open("defender_virus")
            .ps("Set-MpPreference -EnableControlledFolderAccess Enabled", true)
            .done(),

        _ => None,
    }
}

/// The command that opens the extensions page of the browser a finding
/// names (the `browser` evidence of `sw.browser.extensions`).
fn extensions_page(browser: Option<&str>, family: OsFamily) -> Option<&'static str> {
    Some(match (browser?, family) {
        ("Chrome", OsFamily::Linux) => "google-chrome chrome://extensions",
        ("Chromium", OsFamily::Linux) => "chromium chrome://extensions",
        ("Edge", OsFamily::Linux) => "microsoft-edge edge://extensions",
        ("Brave", OsFamily::Linux) => "brave-browser brave://extensions",
        ("Firefox", OsFamily::Linux) => "firefox about:addons",
        ("Chrome", _) => "Start-Process chrome chrome://extensions",
        ("Edge", _) => "Start-Process msedge edge://extensions",
        ("Brave", _) => "Start-Process brave brave://extensions",
        ("Firefox", _) => "Start-Process firefox about:addons",
        _ => return None,
    })
}

/// A local or domain user's SID, the only hive a per-user fix may name.
fn is_user_sid(s: &str) -> bool {
    s.starts_with("S-1-5-21-") && s.bytes().all(|b| b.is_ascii_digit() || b == b'-' || b == b'S')
}

/// Whether the Office rules of an ASR finding are at least auditing, so
/// offering Audit again would be a step with nothing to do.
/// The command a catalogue setting runs, so a shown command and the fix the
/// app applies are the same change.
fn setting_cmd(id: &str) -> String {
    profiles::setting(id).map(|s| s.change(None)).unwrap_or_default()
}

fn asr_audit_done(f: &Finding) -> bool {
    let Some(rules) = ev(f, "rules") else { return false };
    ["Office child processes", "Office executable content", "Office code injection"]
        .iter()
        .all(|name| rules.split("; ").any(|r| r.strip_prefix(name).is_some_and(|v| matches!(v, "=audit" | "=warn" | "=block"))))
}

/// Feature name for the optional-feature checks, in a command.
fn feature_cmd(check_id: &str) -> String {
    let name = profiles::for_check(check_id)
        .find_map(|s| match s.target {
            Target::OptionalFeature { name } => Some(name),
            _ => None,
        })
        .unwrap_or("SMB1Protocol");
    format!("Disable-WindowsOptionalFeature -Online -FeatureName {name} -NoRestart")
}

/// A registry path safe to put inside double quotes in a `reg` command.
fn safe_reg_path(p: &str) -> bool {
    !p.is_empty() && !p.contains(['"', '%', '&', '|', '<', '>', '^', '\n', '\r'])
}

fn is_clsid(c: &str) -> bool {
    c.len() == 38 && c.starts_with('{') && c.ends_with('}') && c[1..37].bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
}

/// winget ids are dotted names (`7zip.7zip`, `Notepad++.Notepad++`); nothing a shell would read.
fn is_winget_id(id: &str) -> bool {
    id.len() <= 100 && id.contains('.') && id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
}

/// A Windows service name safe to put in a command.
fn is_service_name(s: &str) -> bool {
    s.len() <= 80 && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// A published driver package name, `oemNN.inf`.
pub fn is_oem_inf(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    lower
        .strip_prefix("oem")
        .and_then(|r| r.strip_suffix(".inf"))
        .is_some_and(|n| !n.is_empty() && n.len() <= 6 && n.bytes().all(|b| b.is_ascii_digit()))
}

/// `sw.drivers.vulnerable`: steps for the driver's real state.
/// A remote-access program: the actions the check found possible here, as
/// buttons; otherwise the Apps settings page.
fn remote_tool(f: &Finding) -> Option<Remediation> {
    let Some(fix) = f.fix.as_ref() else {
        return R::new(Tier::Manual, "sw.remote.installed").open("apps").done();
    };
    let mut actions = vec![fix.action_id.clone()];
    actions.extend(ev(f, "actions").unwrap_or_default().split(", ").filter(|a| !a.is_empty() && *a != fix.action_id).map(str::to_owned));
    let mut r = R::new(Tier::Guided, "sw.remote.installed");
    for action in actions {
        let mut step = FixRef::new(action);
        step.args = fix.args.clone();
        r = r.fix(step);
    }
    r.open("apps").done()
}

fn vulnerable_driver(f: &Finding) -> Option<Remediation> {
    use Tier::Guided;
    let svc = ev(f, "service").filter(|s| is_service_name(s));
    let inf = ev(f, "driver_package").filter(|s| is_oem_inf(s));
    let disabled = ev(f, "start_type") == Some("disabled");
    let blocklist_on = ev(f, "blocklist") == Some("on");
    let hvci_on = ev(f, "memory_integrity") == Some("on");
    let restart = ev(f, "phase") == Some("restart_needed");
    let mut r = R::new(Guided, "sw.drivers.vulnerable");
    if restart {
        r = r.variant("restart");
    } else if blocklist_on && hvci_on && ev(f, "loaded") != Some("true") {
        r = r.variant("blocked");
    } else if svc.is_none() {
        r = r.variant("no_service");
    }
    if let Some(s) = svc {
        r = r.arg("service", s);
    }
    if let Some(i) = inf {
        r = r.arg("inf", i);
    }
    // Turn on the protections that are off; never the ones already on.
    if !blocklist_on {
        r = r.setting("win.driver_blocklist");
    }
    if let Some(s) = svc
        && !disabled
    {
        r = r.fix(setting_fix("win.driver_service_off", Some(s))).cmd(format!("sc.exe config {s} start= disabled"), true);
    }
    if !hvci_on {
        r = r.open("defender_core_isolation");
    }
    if restart {
        r = r.open("restart_10min").open("restart_now");
    }
    // Removing the package is permanent and leaves the vendor's program without its driver.
    match inf {
        Some(i) => {
            r.fix(FixRef::new(REMOVE_DRIVER_PACKAGE).arg("inf", i)).cmd(format!("pnputil /delete-driver {i} /uninstall"), true).done()
        }
        None => r.cmd("pnputil /enum-drivers", true).done(),
    }
}

fn is_thumbprint(t: &str) -> bool {
    t.len() == 40 && t.bytes().all(|b| b.is_ascii_hexdigit())
}

fn with_cmd(text: &'static str) -> impl FnOnce(Remediation) -> Remediation {
    move |r| r.command("cmd", text, true)
}

fn with_cmd_ps(text: &'static str) -> impl FnOnce(Remediation) -> Remediation {
    move |r| r.command("powershell", text, false)
}

/// The command form of the first setting this finding still needs.
fn with_first_fix_cmd(f: &Finding, check_id: &str) -> impl FnOnce(Remediation) -> Remediation {
    let next = pending_settings(f, check_id).first().map(|s| s.change(None));
    move |r| match next {
        Some(c) => r.command(if c.starts_with("reg ") || c.starts_with("auditpol ") { "cmd" } else { "powershell" }, c, true),
        None => r,
    }
}

/// Checks every Windows entry in the table answers with a tier and at least
/// one place to open or command to copy. Used by the agent's registry test.
pub fn covers(check_id: &str) -> bool {
    covers_on(check_id, OsFamily::Windows)
}

/// [`covers`] for one platform's table.
pub fn covers_on(check_id: &str, family: OsFamily) -> bool {
    let f = Finding::new(check_id, crate::Domain::Os, crate::Severity::Medium, crate::Status::Fail, "probe");
    for_finding_on(&f, family).is_some_and(|r| r.has_open_or_command())
}

/// For tests and the docs: the args of every text step, by key.
pub fn text_keys(r: &Remediation) -> BTreeMap<String, BTreeMap<String, String>> {
    r.steps
        .iter()
        .filter_map(|s| match s {
            Step::Text { key, args } => Some((key.clone(), args.clone())),
            _ => None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Domain, Severity, Status};

    fn finding(id: &str, ev: &[(&str, &str)]) -> Finding {
        let mut f = Finding::new(id, Domain::Os, Severity::High, Status::Fail, "x");
        for (k, v) in ev {
            f = f.evidence(*k, *v);
        }
        f
    }

    /// The Windows/Linux table, whatever platform runs the tests.
    fn wl(f: &Finding) -> Option<Remediation> {
        for_finding_on(f, OsFamily::Windows)
    }

    fn attach_wl(f: &mut Finding) {
        attach_on(f, OsFamily::Windows)
    }

    /// Leftover processes: a read-only look at exactly the named ids.
    #[test]
    fn leftover_processes_are_shown_by_id_only() {
        let cmd = |f: &Finding, fam| {
            for_finding_on(f, fam)
                .and_then(|r| r.steps.iter().find_map(|s| if let Step::Command { text, .. } = s { Some(text.clone()) } else { None }))
        };
        let one = finding("os.health.leftovers", &[("pid", "4242")]);
        assert!(cmd(&one, OsFamily::Windows).unwrap().starts_with("Get-Process -Id 4242 "));
        let two = finding("os.health.leftovers", &[("pids", "11, 13")]);
        assert_eq!(cmd(&two, OsFamily::Linux).unwrap(), "ps -o pid,ppid,etime,rss,comm -p 11,13");
        // Ids that are not plain numbers never reach the command: the general list is shown instead.
        let bad = cmd(&finding("os.health.leftovers", &[("pid", "1; rm -rf /")]), OsFamily::Linux).unwrap();
        assert!(!bad.contains("rm -rf") && bad.starts_with("ps -eo "), "{bad}");
    }

    fn fixes(r: &Remediation) -> Vec<FixRef> {
        r.steps.iter().filter_map(|s| if let Step::Fix(f) = s { Some(f.clone()) } else { None }).collect()
    }

    /// The app counts "Fix all safe" by this marker, so it must match the rule the planner uses.
    #[test]
    fn fix_all_safe_marker_matches_the_batch_rule() {
        let (mut marked, mut unmarked) = (0, 0);
        for s in profiles::SETTINGS.iter().filter(|s| s.family == OsFamily::CURRENT && !s.target.per_item()) {
            let f = setting_fix(s.id, None);
            assert_eq!(f.args.get("batch").map(String::as_str) == Some("1"), s.batch_safe(s.family), "{}", s.id);
            if f.args.contains_key("batch") {
                marked += 1;
            } else {
                unmarked += 1;
            }
        }
        assert!(marked > 0 && unmarked > 0, "{marked} marked, {unmarked} not");
    }

    #[test]
    fn every_fix_names_a_real_setting_and_every_open_a_known_target() {
        let mapped: Vec<&str> = crate::frameworks::MAPPINGS.iter().map(|m| m.check_id).collect();
        for id in mapped {
            let Some(r) = wl(&finding(id, &[])) else { continue };
            for s in &r.steps {
                match s {
                    Step::Fix(f) if f.action_id == FIX_SETTING => {
                        let sid = &f.args["setting"];
                        let setting = profiles::setting(sid).unwrap_or_else(|| panic!("{id}: unknown setting {sid}"));
                        assert_eq!(setting.target.per_item(), f.args.contains_key("item"), "{id}: {sid}");
                    }
                    Step::Open { target_id } => {
                        assert!(target_id.starts_with("app:") || OPEN_TARGETS.contains(&target_id.as_str()), "{id}: {target_id}");
                    }
                    Step::Text { key, .. } => assert!(key.starts_with(&format!("rem.{id}")), "{id}: {key}"),
                    _ => {}
                }
            }
        }
    }

    #[test]
    fn linked_profile_settings_become_fixes() {
        for s in profiles::SETTINGS.iter().filter(|s| s.family == crate::OsFamily::Windows && !s.target.per_item()) {
            // Hardening no check measures, and retired ids kept for old journal rows.
            let Some(check) = s.check_id else { continue };
            let r = wl(&finding(check, &[])).unwrap_or_else(|| panic!("{check} has no remedy"));
            let named = fixes(&r).iter().any(|f| f.args.get("setting").map(String::as_str) == Some(s.id));
            // Checks that pick one setting from evidence name it only then.
            let by_evidence = matches!(
                check,
                "net.firewall.profiles"
                    | "net.firewall.remote_rules"
                    | "net.remote.services"
                    | "net.remote.rdp"
                    | "net.proxy.settings"
                    | "net.hosts.redirects"
                    | "net.certs.roots"
                    | "os.defender.antivirus"
                    | "os.browser.policy"
                    | "os.hardening.exploit_protection"
                    | "os.identity.autologon"
                    | "os.power.plan"
                    | "hw.disk.trim"
            );
            assert!(named || by_evidence, "{} is not offered on {check}", s.id);
        }
    }

    #[test]
    fn evidence_picks_the_item() {
        let f = finding("os.defender.exclusions", &[("kind", "path"), ("value", r"C:\It's\*")]);
        let r = wl(&f).unwrap();
        assert_eq!(r.tier, Tier::Auto);
        assert_eq!(fixes(&r)[0], setting_fix("win.defender_exclusion_path", Some(r"C:\It's\*")));
        assert!(r.steps.iter().any(|s| matches!(s, Step::Command { text, .. } if text.ends_with(r"'C:\It''s\*'"))));

        let r = wl(&finding("net.firewall.remote_rules", &[("group", "Remote Desktop")])).unwrap();
        assert_eq!(fixes(&r)[0], setting_fix("win.fw_group_28752", None));
        let r = wl(&finding("net.firewall.remote_rules", &[("group", "My app")])).unwrap();
        assert_eq!(r.tier, Tier::Manual);
        assert!(fixes(&r).is_empty());

        let r = wl(&finding("net.firewall.profiles", &[("profile", "Public")])).unwrap();
        assert_eq!(fixes(&r), vec![setting_fix("win.fw_public", None)]);

        let r = wl(&finding("net.remote.services", &[("service", "RemoteRegistry")])).unwrap();
        assert_eq!(fixes(&r), vec![setting_fix("win.svc_remote_registry", None)]);

        let r = wl(&finding("net.certs.roots", &[("store", r"LocalMachine\Root"), ("thumbprint", "../../etc")])).unwrap();
        assert!(fixes(&r).is_empty(), "only a real thumbprint is passed on");

        let mut resume = finding("os.bitlocker.os_volume", &[("protection_status", "0"), ("conversion_status", "fully encrypted")]);
        let r = wl(&resume).unwrap();
        assert_eq!(fixes(&r), vec![FixRef::new(BITLOCKER_RESUME)]);
        resume.evidence.insert("conversion_status".into(), "fully decrypted".into());
        let r = wl(&resume).unwrap();
        assert_eq!(r.tier, Tier::Guided);
        assert!(fixes(&r).is_empty(), "enabling BitLocker is the Windows wizard, never automatic");
    }

    #[test]
    fn app_and_driver_remedies_take_safe_evidence_only() {
        let r = wl(&finding("sw.vuln.apps", &[("winget_id", "Notepad++.Notepad++")])).unwrap();
        assert_eq!(fixes(&r), vec![FixRef::new(PACKAGE_UPGRADE).arg("package", "Notepad++.Notepad++")]);
        let r = wl(&finding("sw.vuln.apps", &[("winget_id", "x & del C:")])).unwrap();
        assert!(fixes(&r).is_empty());
        assert_eq!(r.tier, Tier::Manual);
        let r = wl(&finding("sw.drivers.vulnerable", &[("service", "AsusSAIO")])).unwrap();
        assert_eq!(fixes(&r), vec![setting_fix("win.driver_blocklist", None), setting_fix("win.driver_service_off", Some("AsusSAIO"))]);
        assert!(r.steps.iter().any(|s| matches!(s, Step::Command { text, .. } if text == "sc.exe config AsusSAIO start= disabled")));
        let r = wl(&finding("sw.drivers.vulnerable", &[("service", "a;b")])).unwrap();
        assert!(!r.steps.iter().any(|s| matches!(s, Step::Command { text, .. } if text.contains("a;b"))));
    }

    fn commands(r: &Remediation) -> Vec<&str> {
        r.steps.iter().filter_map(|s| if let Step::Command { text, .. } = s { Some(text.as_str()) } else { None }).collect()
    }

    fn text_key(r: &Remediation) -> &str {
        match &r.steps[0] {
            Step::Text { key, .. } => key,
            _ => panic!("no text first"),
        }
    }

    #[test]
    fn a_remote_tool_offers_the_actions_it_has() {
        let found = finding("sw.remote.installed", &[("actions", "sw.remote.disable, sw.remote.uninstall")])
            .fix(FixRef::new("sw.remote.disable").arg("app", "TeamViewer"));
        let r = wl(&found).unwrap();
        assert_eq!(r.tier, Tier::Guided);
        assert_eq!(
            fixes(&r),
            vec![FixRef::new("sw.remote.disable").arg("app", "TeamViewer"), FixRef::new("sw.remote.uninstall").arg("app", "TeamViewer")]
        );
        assert!(commands(&r).is_empty(), "winget list fixes nothing");
        let none = wl(&finding("sw.remote.installed", &[])).unwrap();
        assert_eq!(none.tier, Tier::Manual);
        assert!(fixes(&none).is_empty());
    }

    #[test]
    fn vulnerable_driver_steps_follow_the_real_state() {
        let on = [
            ("service", "AsusSAIO"),
            ("driver_package", "oem276.inf"),
            ("blocklist", "on"),
            ("memory_integrity", "on"),
            ("loaded", "false"),
        ];
        // Everything done but the package: no setting fix, no sc.exe, no Core isolation link.
        let mut ev1 = on.to_vec();
        ev1.push(("start_type", "disabled"));
        let r = wl(&finding("sw.drivers.vulnerable", &ev1)).unwrap();
        assert_eq!(text_key(&r), "rem.sw.drivers.vulnerable.blocked");
        assert_eq!(fixes(&r), vec![FixRef::new(REMOVE_DRIVER_PACKAGE).arg("inf", "oem276.inf")]);
        assert_eq!(commands(&r), vec!["pnputil /delete-driver oem276.inf /uninstall"]);
        assert!(!r.steps.iter().any(|s| matches!(s, Step::Open { .. })));

        // Mitigations on, driver still enabled and loaded: service step with the real name.
        let mut ev2 = on.to_vec();
        ev2.extend([("start_type", "system"), ("loaded", "true")]);
        let r = wl(&finding("sw.drivers.vulnerable", &ev2)).unwrap();
        assert_eq!(text_key(&r), "rem.sw.drivers.vulnerable");
        assert!(fixes(&r).contains(&setting_fix("win.driver_service_off", Some("AsusSAIO"))));
        assert!(!fixes(&r).contains(&setting_fix("win.driver_blocklist", None)));
        assert!(commands(&r).contains(&"sc.exe config AsusSAIO start= disabled"));

        // Disabled but still loaded: restart, with the restart links.
        let mut ev3 = on.to_vec();
        ev3.extend([("start_type", "disabled"), ("loaded", "true"), ("phase", "restart_needed")]);
        let r = wl(&finding("sw.drivers.vulnerable", &ev3)).unwrap();
        assert_eq!(text_key(&r), "rem.sw.drivers.vulnerable.restart");
        assert!(r.steps.iter().any(|s| matches!(s, Step::Open { target_id } if target_id == "restart_10min")));
        assert!(!commands(&r).iter().any(|c| c.starts_with("sc.exe")));

        // Protections off and no package known: turn them on, plain enumeration.
        let r = wl(&finding(
            "sw.drivers.vulnerable",
            &[("service", "X"), ("start_type", "on demand"), ("blocklist", "off"), ("memory_integrity", "off")],
        ))
        .unwrap();
        assert!(fixes(&r).contains(&setting_fix("win.driver_blocklist", None)));
        assert!(r.steps.iter().any(|s| matches!(s, Step::Open { target_id } if target_id == "defender_core_isolation")));
        assert!(commands(&r).contains(&"pnputil /enum-drivers"));
        // Hostile inf names never reach a command.
        let r = wl(&finding("sw.drivers.vulnerable", &[("driver_package", "oem1.inf & del x")])).unwrap();
        assert!(!commands(&r).iter().any(|c| c.contains("del x")));
        assert!(is_oem_inf("OEM276.inf") && !is_oem_inf("oem.inf") && !is_oem_inf("x.inf"));
    }

    #[test]
    fn firmware_group_suspends_bitlocker_first() {
        for id in FIRMWARE_CHECKS {
            let r = wl(&finding(id, &[])).unwrap();
            let fix = r.steps.iter().position(|s| matches!(s, Step::Fix(f) if f.action_id == BITLOCKER_SUSPEND_ONCE)).unwrap();
            let open = r.steps.iter().position(|s| matches!(s, Step::Open { target_id } if target_id == "firmware")).unwrap();
            assert!(fix < open, "{id}");
        }
        let r = wl(&finding("hw.boot.uefi", &[])).unwrap();
        assert!(r.steps.iter().any(|s| matches!(s, Step::Command { text, .. } if text.contains("/validate"))));
        assert!(!r.steps.iter().any(|s| matches!(s, Step::Command { text, .. } if text.contains("/convert"))));
    }

    fn setting_ids(r: &Remediation) -> Vec<String> {
        fixes(r).iter().map(|f| f.args["setting"].clone()).collect()
    }

    /// The bug QA found: a finding's Fix planned a setting already done.
    #[test]
    fn checks_that_clear_together_lead_with_the_whole_group() {
        for (check, first) in [
            ("os.legacy.schannel", "win.rc4_off"),
            ("os.identity.restrict_anonymous", "win.restrict_anonymous_sam"),
            ("os.hardening.uac", "win.uac"),
        ] {
            let r = wl(&finding(check, &[])).unwrap();
            let lead = &fixes(&r)[0];
            assert_eq!((lead.args["setting"].as_str(), lead.args.get("group").map(String::as_str)), (first, Some("1")), "{check}");
        }
        let r = wl(&finding("os.legacy.schannel", &[])).unwrap();
        assert!(setting_ids(&r).contains(&"win.tls10_server".to_owned()), "each one is still offered alone");
    }

    /// Full scan, 2026-11-09: settings already right led the fix list.
    #[test]
    fn partly_satisfied_groups_offer_only_what_is_wrong() {
        // The scanned machine: only RestrictAnonymous is wrong.
        let r = wl(&finding(
            "os.identity.restrict_anonymous",
            &[("RestrictAnonymous", "0"), ("RestrictAnonymousSAM", "1"), ("EveryoneIncludesAnonymous", "0")],
        ))
        .unwrap();
        assert_eq!(fixes(&r), vec![setting_fix("win.restrict_anonymous", None)], "one left needs no group");
        assert_eq!(commands(&r), [r#"reg add "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" /v RestrictAnonymous /t REG_DWORD /d 1 /f"#]);

        // A value left unset is wrong only where the check says so.
        let r = wl(&finding(
            "os.identity.restrict_anonymous",
            &[("RestrictAnonymous", "not set"), ("RestrictAnonymousSAM", "0"), ("EveryoneIncludesAnonymous", "not set")],
        ))
        .unwrap();
        assert_eq!(fixes(&r)[0].args.get("group").map(String::as_str), Some("1"));
        assert_eq!(setting_ids(&r), ["win.restrict_anonymous_sam", "win.restrict_anonymous_sam", "win.restrict_anonymous"]);

        // RC4 is off; the TLS sides that are not lead, with the group fix.
        let protocols = "TLS 1.0 Server=1; TLS 1.0 Client=default; TLS 1.1 Server=0; TLS 1.1 Client=0";
        let r = wl(&finding("os.legacy.schannel", &[("rc4", "0"), ("protocols", protocols)])).unwrap();
        assert_eq!(setting_ids(&r), ["win.tls10_server", "win.tls10_server", "win.tls10_client"]);
        assert_eq!(fixes(&r)[0].args["group"], "1");
        let r = wl(&finding(
            "os.legacy.schannel",
            &[("rc4", "default (off)"), ("protocols", "TLS 1.0 Server=default; TLS 1.0 Client=0; TLS 1.1 Server=0; TLS 1.1 Client=0")],
        ))
        .unwrap();
        assert_eq!(fixes(&r), vec![setting_fix("win.tls10_server", None)]);
        let r = wl(&finding(
            "os.legacy.schannel",
            &[("rc4", "1"), ("protocols", "TLS 1.0 Server=0; TLS 1.0 Client=0; TLS 1.1 Server=0; TLS 1.1 Client=0")],
        ))
        .unwrap();
        assert_eq!(setting_ids(&r), ["win.rc4_off"]);

        let r =
            wl(&finding("os.hardening.uac", &[("EnableLUA", "1"), ("ConsentPromptBehaviorAdmin", "0"), ("PromptOnSecureDesktop", "1")]))
                .unwrap();
        assert_eq!(fixes(&r), vec![setting_fix("win.uac_consent", None)]);

        // The other grouped checks: fix and command both follow the evidence.
        let r = wl(&finding("os.identity.sleep_lock", &[("ac", "1"), ("dc", "0")])).unwrap();
        assert_eq!(setting_ids(&r), ["win.wake_lock_dc"]);
        let r = wl(&finding(
            "os.hardening.process_cmdline_audit",
            &[("ProcessCreationIncludeCmdLine_Enabled", "unset"), ("audit_process_creation", "On")],
        ))
        .unwrap();
        assert_eq!(setting_ids(&r), ["win.audit_cmdline"]);
        assert!(commands(&r)[0].contains("ProcessCreationIncludeCmdLine_Enabled"), "{:?}", commands(&r));
        let r = wl(&finding("os.hardening.ps_module_logging", &[("EnableModuleLogging", "1"), ("ModuleNames", "(none)")])).unwrap();
        assert_eq!(setting_ids(&r), ["win.ps_module_names"]);
        assert!(commands(&r)[0].contains("ModuleNames"), "{:?}", commands(&r));
        let r = wl(&finding("os.legacy.cert_padding", &[("native", "1"), ("wow6432node", "not set")])).unwrap();
        assert_eq!(setting_ids(&r), ["win.cert_padding_wow"]);
        assert!(commands(&r)[0].contains("Wow6432Node"), "{:?}", commands(&r));
        let r = wl(&finding("os.hardening.smartscreen", &[("SmartScreenEnabled", "Off"), ("EnableSmartScreen_policy", "unset")])).unwrap();
        assert_eq!(setting_ids(&r), ["win.smartscreen_explorer"]);
        assert!(commands(&r)[0].contains("SmartScreenEnabled"), "{:?}", commands(&r));
        let r = wl(&finding(
            "os.hardening.remote_credential_guard",
            &[("RestrictedRemoteAdministration", "1"), ("RestrictedRemoteAdministrationType", "1")],
        ))
        .unwrap();
        assert_eq!(setting_ids(&r), ["win.rcg_type"]);
    }

    #[test]
    fn extension_findings_open_their_own_browser() {
        let cmd = |b: &str, family| {
            commands(&for_finding_on(&finding("sw.browser.extensions", &[("browser", b)]), family).unwrap())
                .iter()
                .map(|c| c.to_string())
                .collect::<Vec<_>>()
        };
        assert_eq!(cmd("Chrome", OsFamily::Windows), ["Start-Process chrome chrome://extensions"]);
        assert_eq!(cmd("Edge", OsFamily::Windows), ["Start-Process msedge edge://extensions"]);
        assert_eq!(cmd("Brave", OsFamily::Windows), ["Start-Process brave brave://extensions"]);
        assert_eq!(cmd("Firefox", OsFamily::Windows), ["Start-Process firefox about:addons"]);
        assert_eq!(cmd("Chromium", OsFamily::Linux), ["chromium chrome://extensions"]);
        assert!(cmd("Netscape", OsFamily::Windows).is_empty(), "no guessing another browser");
        let r = wl(&finding("sw.browser.extensions", &[])).unwrap();
        assert!(r.steps.iter().any(|s| matches!(s, Step::Open { target_id } if target_id == "apps")));
    }

    #[test]
    fn a_personal_pc_gets_no_organisation_only_steps() {
        let text =
            |r: &Remediation| r.steps.iter().find_map(|s| if let Step::Text { key, .. } = s { Some(key.clone()) } else { None }).unwrap();
        let has_gpo = |r: &Remediation| r.steps.iter().any(|s| matches!(s, Step::Open { target_id } if target_id == "group_policy"));
        let home = wl(&finding("os.appcontrol.enforced", &[("managed", "false")])).unwrap();
        assert_eq!((text(&home).as_str(), has_gpo(&home)), ("rem.os.appcontrol.enforced.home", false));
        assert!(has_gpo(&wl(&finding("os.appcontrol.enforced", &[])).unwrap()));
        assert_eq!(text(&wl(&finding("net.ports.listening", &[("port", "tcp/445")])).unwrap()), "rem.net.ports.listening.smb");
        assert_eq!(text(&wl(&finding("net.ports.listening", &[("port", "tcp/6379")])).unwrap()), "rem.net.ports.listening");
    }

    #[test]
    fn office_commands_name_the_users_hive() {
        let sid = "S-1-5-21-1-2-3-1001";
        let r = wl(&finding("os.office.macros", &[("sid", sid)])).unwrap();
        let c = commands(&r);
        assert_eq!(c.len(), 2);
        assert!(c.iter().all(|c| c.contains(&format!(r"HKU\{sid}\Software\Policies")) && !c.contains("HKCU")), "{c:?}");
        assert!(r.steps.iter().any(|s| matches!(s, Step::Command { needs_admin: true, .. })));
        // Without a usable SID there is no hive to name.
        for ev in [vec![], vec![("sid", "bad; rm")]] {
            let r = wl(&finding("os.office.macros", &ev)).unwrap();
            assert!(commands(&r).is_empty() && fixes(&r).is_empty());
            assert!(r.has_open_or_command());
        }
    }

    #[test]
    fn manual_wifi_offers_no_manual_connect_command() {
        let r = wl(&finding("net.wifi.open_profiles", &[("profile", "STARLINK"), ("auto_connect", "false")])).unwrap();
        assert_eq!(commands(&r), [r#"netsh wlan delete profile name="STARLINK""#]);
        let r = wl(&finding("net.wifi.open_profiles", &[("profile", "Cafe"), ("auto_connect", "true")])).unwrap();
        assert_eq!(commands(&r), [r#"netsh wlan set profileparameter name="Cafe" connectionmode=manual"#]);
    }

    #[test]
    fn netbios_offers_the_per_interface_fix() {
        let r = wl(&finding("os.hardening.netbios", &[])).unwrap();
        assert_eq!(setting_ids(&r), ["win.netbios_off"]);
        assert!(commands(&r)[0].contains("NetbiosOptions"), "{:?}", commands(&r));
    }

    #[test]
    fn evidence_decides_which_steps_exist() {
        // Manual-connect Wi-Fi: forgetting is the only step that changes anything.
        let r = wl(&finding("net.wifi.open_profiles", &[("profile", "STARLINK"), ("auto_connect", "false")])).unwrap();
        assert_eq!(fixes(&r), vec![setting_fix("win.wifi_forget", Some("STARLINK"))]);
        let r = wl(&finding("net.wifi.open_profiles", &[("profile", "Cafe"), ("auto_connect", "true")])).unwrap();
        assert_eq!(fixes(&r), vec![setting_fix("win.wifi_forget", Some("Cafe")), setting_fix("win.wifi_manual", Some("Cafe"))]);

        // ASR: Audit first, then Block is what is left.
        let r = wl(&finding("os.asr.rules", &[("rules", "(none)")])).unwrap();
        assert_eq!(setting_ids(&r), ["win.asr_office_audit", "win.asr_office_block"]);
        let audited = "Office child processes=audit; Office executable content=audit; Office code injection=block";
        let r = wl(&finding("os.asr.rules", &[("rules", audited)])).unwrap();
        assert_eq!(setting_ids(&r), ["win.asr_office_block"]);
        let r = wl(&finding("os.office.macro_win32_api", &[("action", "off")])).unwrap();
        assert_eq!(setting_ids(&r), ["win.asr_win32_audit", "win.asr_win32_block"]);
        let r = wl(&finding("os.office.macro_win32_api", &[("action", "audit")])).unwrap();
        assert_eq!(setting_ids(&r), ["win.asr_win32_block"]);
        // Launch audit S4: the shown command is the next step's, not AuditMode once audit is done,
        // and it names the rules the check reads.
        let cmd = |f: &Finding| commands(&wl(f).unwrap()).join("\n");
        let off = cmd(&finding("os.office.macro_win32_api", &[("action", "off")]));
        assert!(off.contains("92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b") && off.ends_with("AuditMode"), "{off}");
        let audit = cmd(&finding("os.office.macro_win32_api", &[("action", "audit")]));
        assert!(audit.ends_with("Enabled") && !audit.contains("AuditMode"), "{audit}");
        let first = cmd(&finding("os.asr.rules", &[("rules", "(none)")]));
        assert!(first.contains("AuditMode") && first.contains("3b576869-a4ec-4529-8536-b80a7769e899"), "{first}");
        assert!(!first.contains("9e6c4e1f"), "the LSASS rule is not one this check reads: {first}");
        let then = cmd(&finding("os.asr.rules", &[("rules", audited)]));
        assert!(then.contains("Enabled") && !then.contains("AuditMode"), "{then}");

        let sid = "S-1-5-21-1-2-3-1001";
        // AlwaysInstallElevated: only the halves that are set.
        let r = wl(&finding("os.identity.always_install_elevated", &[("machine", "not set"), ("user_sids", sid)])).unwrap();
        assert_eq!(fixes(&r), vec![setting_fix("win.always_install_elevated_user", Some(sid))]);
        let r = wl(&finding("os.identity.always_install_elevated", &[("machine", "1"), ("user_sids", "")])).unwrap();
        assert_eq!(setting_ids(&r), ["win.always_install_elevated"]);

        // Leftover password: delete it; the sign-in setting is already off.
        let r = wl(&finding("os.identity.autologon", &[("variant", "leftover")])).unwrap();
        assert_eq!(setting_ids(&r), ["win.autologon_password"]);
        let r = wl(&finding("os.identity.autologon", &[("variant", "plaintext")])).unwrap();
        assert_eq!((fixes(&r)[0].args["setting"].as_str(), fixes(&r)[0].args.contains_key("group")), ("win.autologon_off", true));

        let r = wl(&finding("os.office.macros", &[("sid", sid)])).unwrap();
        assert_eq!(fixes(&r), vec![setting_fix("win.office_macros", Some(sid))]);
        assert!(fixes(&wl(&finding("os.office.macros", &[("sid", "bad; rm")])).unwrap()).is_empty());

        let r = wl(&finding("net.proxy.settings", &[("pac_url", "http://x/p"), ("sid", sid)])).unwrap();
        assert_eq!(fixes(&r), vec![setting_fix("win.user_pac", Some(sid))]);
        let r = wl(&finding("os.accounts.no_password", &[("account", "bob")])).unwrap();
        assert_eq!(fixes(&r), vec![setting_fix("win.account_password_required", Some("bob"))]);
        let r = wl(&finding("os.identity.hidden_accounts", &[("account", "bob"), ("sid", sid)])).unwrap();
        assert_eq!(fixes(&r), vec![setting_fix("win.hidden_account_show", Some("bob"))]);

        let r = wl(&finding("os.hardening.exploit_protection", &[("sehop_disabled", "not set")])).unwrap();
        assert!(fixes(&r).is_empty(), "SEHOP is not what is off");
        let r = wl(&finding("os.hardening.exploit_protection", &[("sehop_disabled", "1")])).unwrap();
        assert_eq!(setting_ids(&r), ["win.sehop"]);

        let r = wl(&finding("os.browser.policy", &[("subject", "Google Chrome")])).unwrap();
        assert_eq!(fixes(&r)[0].args["setting"], "win.chrome_safe_browsing");
        let r = wl(&finding("net.remote.rdp", &[("nla_required", "false")])).unwrap();
        assert_eq!(setting_ids(&r), ["win.rdp_nla", "win.rdp_off"]);
        assert!(fixes(&r).iter().all(|f| f.args.contains_key("group")), "the policy value must change with the local one");

        let r = wl(&finding("hw.usb.autoplay", &[])).unwrap();
        assert_eq!(setting_ids(&r), ["win.autorun_commands", "win.autorun_drives"]);
    }

    #[test]
    fn attach_fills_problems_only() {
        let mut f = finding("os.defender.realtime", &[]);
        attach_wl(&mut f);
        assert_eq!(f.fix, Some(setting_fix("win.defender_realtime", None)));
        assert_eq!(f.remedy.as_ref().unwrap().tier, Tier::Auto);
        let mut ok = Finding::new("os.defender.realtime", Domain::Os, Severity::High, Status::Pass, "on");
        attach_wl(&mut ok);
        assert!(ok.remedy.is_none() && ok.fix.is_none());
        // A check's own fix is kept.
        let mut own = finding("os.update.pending", &[]).fix(FixRef::new(OS_UPDATE_INSTALL).arg("security_only", "true"));
        attach_wl(&mut own);
        assert_eq!(own.fix.unwrap().args["security_only"], "true");
    }

    #[test]
    fn commands_carry_no_display_names() {
        // Language-independent identifiers only.
        for m in crate::frameworks::MAPPINGS {
            let Some(r) = wl(&finding(m.check_id, &[])) else { continue };
            for s in &r.steps {
                if let Step::Command { text, .. } = s {
                    for bad in ["-DisplayName", "-DisplayGroup", "Administrators'", "net localgroup"] {
                        assert!(!text.contains(bad), "{}: {text}", m.check_id);
                    }
                }
            }
        }
    }

    #[test]
    fn every_macos_open_target_is_listed() {
        for id in MAC_OPEN_TARGETS {
            assert!(OPEN_TARGETS.contains(id), "{id}");
        }
        for m in crate::frameworks::MAPPINGS {
            let Some(r) = for_finding_on(&finding(m.check_id, &[]), OsFamily::MacOS) else { continue };
            for s in &r.steps {
                match s {
                    Step::Open { target_id } => {
                        assert!(target_id.starts_with("app:") || OPEN_TARGETS.contains(&target_id.as_str()), "{target_id}")
                    }
                    Step::Text { key, .. } => assert_eq!(key, &format!("rem.{}.mac", m.check_id)),
                    Step::Fix(f) if f.action_id == FIX_SETTING => {
                        assert_eq!(profiles::setting(&f.args["setting"]).unwrap().family, OsFamily::MacOS, "{}", m.check_id)
                    }
                    _ => {}
                }
            }
        }
    }

    #[test]
    fn every_macos_setting_is_offered_by_its_check() {
        for s in profiles::SETTINGS.iter().filter(|s| s.family == OsFamily::MacOS) {
            let Some(check) = s.check_id else { continue };
            let ev: &[(&str, &str)] = match s.id {
                "mac.screen_sharing" => &[("service", "Screen Sharing")],
                "mac.file_sharing" => &[("service", "File Sharing (SMB)")],
                "mac.remote_apple_events" => &[("service", "Remote Apple Events")],
                _ => &[],
            };
            let r = for_finding_on(&finding(check, ev), OsFamily::MacOS).unwrap_or_else(|| panic!("{check}"));
            assert!(fixes(&r).iter().any(|f| f.args.get("setting").map(String::as_str) == Some(s.id)), "{} not offered on {check}", s.id);
        }
    }

    #[test]
    fn ai_findings_link_their_safe_fix() {
        let on = |f: &Finding, fam| for_finding_on(f, fam).map(|r| (r.tier, fixes(&r))).unwrap();
        let bypass = finding("sw.ai.config", &[("file", "/home/alex/.claude/settings.json"), ("setting", "permissions.defaultMode")])
            .key("sum.sw.ai.config.bypass", &[("tool", "Claude Code"), ("user", "alex")]);
        let want = FixRef::new(AI_FIX).arg("file", "/home/alex/.claude/settings.json").arg("setting", "permissions.defaultMode");
        assert_eq!(on(&bypass, OsFamily::Linux), (Tier::Guided, vec![want]));
        let hook = finding("sw.ai.config", &[("file", "/f"), ("setting", "hooks")]).key("sum.sw.ai.config.hook_temp", &[]);
        assert!(on(&hook, OsFamily::Linux).1.is_empty(), "hooks are the user's to judge");
        let server = finding("sw.ai.mcp", &[("file", "/f"), ("server", "fs"), ("scope", "/p")]).key("sum.sw.ai.mcp.unpinned", &[]);
        assert_eq!(on(&server, OsFamily::Linux).1, [FixRef::new(AI_FIX).arg("file", "/f").arg("server", "fs").arg("scope", "/p")]);
        let gw = finding("net.ai.openclaw", &[("file", "/f"), ("setting", "gateway.bind")]).key("sum.net.ai.openclaw.exposed", &[]);
        assert_eq!(on(&gw, OsFamily::MacOS).1, [FixRef::new(AI_FIX).arg("file", "/f").arg("bind", "gateway.bind")]);
        let sid = "S-1-5-21-1-2-3-1001";
        let env =
            |var: &str, place: &str| finding("net.ai.env", &[("variable", var), ("registry", place)]).key("sum.net.ai.env.bind_all", &[]);
        let ollama = env("OLLAMA_HOST", &format!(r"HKU\{sid}\Environment"));
        assert_eq!(on(&ollama, OsFamily::Windows).1, [setting_fix("win.ai_ollama_host", Some(sid))]);
        assert!(on(&env("OLLAMA_HOST", r"HKLM\SYSTEM\Environment"), OsFamily::Windows).1.is_empty(), "machine-wide: not per user");
        assert!(on(&env("OTHER", &format!(r"HKU\{sid}\Environment")), OsFamily::Windows).1.is_empty());
    }

    #[test]
    fn ai_checks_take_their_sentence_from_the_summary() {
        let f = finding("sw.ai.mcp", &[]).key("sum.sw.ai.mcp.unpinned", &[("server", "fs"), ("tool", "Claude Code"), ("user", "alice")]);
        for family in [OsFamily::Windows, OsFamily::Linux, OsFamily::MacOS] {
            let r = for_finding_on(&f, family).unwrap();
            assert_eq!(text_keys(&r).keys().collect::<Vec<_>>(), ["rem.sw.ai.mcp.unpinned"]);
        }
        for id in [
            "sw.ai.tools",
            "sw.ai.config",
            "sw.ai.mcp",
            "sw.ai.skills",
            "net.ai.servers",
            "net.ai.openclaw",
            "net.ai.env",
            "net.ai.tunnels",
            "sw.ai.rules",
            "sw.ai.extensions",
            "sw.ai.models",
        ] {
            assert!(covers_on(id, OsFamily::Windows) && covers_on(id, OsFamily::MacOS), "{id}");
        }
        let env = finding("net.ai.env", &[("file", "/home/alice/.zshrc")])
            .key("sum.net.ai.env.host", &[("var", "V"), ("host", "h"), ("user", "u")]);
        let r = for_finding_on(&env, OsFamily::Linux).unwrap();
        assert_eq!(text_keys(&r).keys().collect::<Vec<_>>(), ["rem.net.ai.env.host"]);
        assert_eq!(commands(&r).iter().map(|c| c.to_string()).collect::<Vec<_>>(), [r#"xdg-open "$(dirname -- '/home/alice/.zshrc')""#]);
        // Only a tool goes to the installed programs; a setting opens the folder of its file.
        let tool = for_finding_on(&finding("sw.ai.tools", &[]), OsFamily::Windows).unwrap();
        assert!(tool.steps.iter().any(|s| matches!(s, Step::Open { target_id } if target_id == "apps")));
        let f = finding("sw.ai.config", &[("file", r"C:\Users\alice\.claude\it's settings.json")]);
        let cmds = |family| commands(&for_finding_on(&f, family).unwrap()).iter().map(|c| c.to_string()).collect::<Vec<_>>();
        assert_eq!(
            cmds(OsFamily::Windows),
            [r"Invoke-Item -LiteralPath (Split-Path -LiteralPath 'C:\Users\alice\.claude\it''s settings.json')"]
        );
        let f = finding("sw.ai.mcp", &[("file", "/home/alice/it's/.mcp.json")]);
        let cmds = |family| commands(&for_finding_on(&f, family).unwrap()).iter().map(|c| c.to_string()).collect::<Vec<_>>();
        assert_eq!(cmds(OsFamily::Linux), [r#"xdg-open "$(dirname -- '/home/alice/it'\''s/.mcp.json')""#]);
        assert_eq!(cmds(OsFamily::MacOS), [r"open -R '/home/alice/it'\''s/.mcp.json'"]);
        let skills = for_finding_on(&finding("sw.ai.skills", &[("folder", "/home/alice/.claude/skills")]), OsFamily::Linux).unwrap();
        assert_eq!(commands(&skills).iter().map(|c| c.to_string()).collect::<Vec<_>>(), ["xdg-open '/home/alice/.claude/skills'"]);
        // A model file and an extensions folder open where they are.
        let model = finding("sw.ai.models", &[("file", "/home/alice/models/x.pt")])
            .key("sum.sw.ai.models.dangerous", &[("file", "x.pt"), ("user", "alice")]);
        let r = for_finding_on(&model, OsFamily::Linux).unwrap();
        assert_eq!(text_keys(&r).keys().collect::<Vec<_>>(), ["rem.sw.ai.models.dangerous"]);
        assert_eq!(
            commands(&r).iter().map(|c| c.to_string()).collect::<Vec<_>>(),
            [r#"xdg-open "$(dirname -- '/home/alice/models/x.pt')""#]
        );
        let ext =
            for_finding_on(&finding("sw.ai.extensions", &[("folder", r"C:\Users\alice\.vscode\extensions")]), OsFamily::Windows).unwrap();
        assert_eq!(
            commands(&ext).iter().map(|c| c.to_string()).collect::<Vec<_>>(),
            [r"Invoke-Item -LiteralPath 'C:\Users\alice\.vscode\extensions'"]
        );
    }
}
