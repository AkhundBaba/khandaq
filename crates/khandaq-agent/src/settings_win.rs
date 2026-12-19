//! The Windows [`SettingStore`]: reads and writes every catalogue target kind.
//!
//! Registry kinds go through `winreg`. Everything else runs a fixed
//! PowerShell script or a system tool by absolute path. Scripts are
//! constants; the only variable parts (a catalogue name, an item already
//! validated by `fixes::valid_item`) reach them as environment variables
//! (`KQ_*`), never spliced into the script text, so no item can change
//! what a script does. Scripts use language-independent identifiers only:
//! SIDs, GUIDs, resource ids, enum names.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use khandaq_core::expert::profiles::{Guard, Prior, Setting, Target};
use serde::Deserialize;
use winreg::enums::{HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ, KEY_WOW64_64KEY, KEY_WRITE, REG_DWORD, REG_EXPAND_SZ, RegType};
use winreg::{RegKey, RegValue};

use crate::profiles::{SettingStore, item_gone};

mod extra;

/// Longest a script or tool may run. Removing an optional feature can take minutes.
const TIMEOUT: Duration = Duration::from_secs(15 * 60);
/// Hosts files larger than this are left alone.
const MAX_HOSTS: usize = 1024 * 1024;

pub struct System {
    /// Where copies of replaced files (hosts, certificates) go.
    backups: PathBuf,
}

impl System {
    pub fn new(backups: PathBuf) -> Self {
        Self { backups }
    }
}

fn system32(exe: &str) -> PathBuf {
    let root = std::env::var_os("SystemRoot").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    root.join("System32").join(exe)
}

fn hosts_path() -> PathBuf {
    system32(r"drivers\etc\hosts")
}

/// Runs `exe args`, feeding `stdin`, with `env` added; stdout on success.
fn run(exe: &Path, args: &[&str], stdin: Option<&str>, env: &[(&str, &str)]) -> Result<String, String> {
    let mut cmd = Command::new(exe);
    cmd.args(args).stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() }).stdout(Stdio::piped()).stderr(Stdio::piped());
    for (k, v) in env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().map_err(|e| format!("{}: {e}", exe.display()))?;
    if let (Some(text), Some(mut pipe)) = (stdin, child.stdin.take()) {
        pipe.write_all(text.as_bytes()).map_err(|e| e.to_string())?;
    }
    let started = Instant::now();
    loop {
        if child.try_wait().map_err(|e| e.to_string())?.is_some() {
            break;
        }
        if started.elapsed() > TIMEOUT {
            let _ = child.kill();
            return Err(format!("{} did not finish in {} minutes", exe.display(), TIMEOUT.as_secs() / 60));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    if out.status.success() {
        Ok(stdout)
    } else {
        let err = String::from_utf8_lossy(&out.stderr);
        let first = err.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or("").to_owned();
        Err(if first.is_empty() { format!("{} failed ({})", exe.display(), out.status) } else { first })
    }
}

/// Runs a fixed PowerShell script. Errors stop it and become `Err`.
/// `-EncodedCommand` (UTF-16LE, base64) keeps multi-line blocks whole,
/// which `-Command -` on stdin does not.
pub(crate) fn ps(script: &str, env: &[(&str, &str)]) -> Result<String, String> {
    let full = format!(
        "$ErrorActionPreference = 'Stop'\n$ProgressPreference = 'SilentlyContinue'\ntry {{\n{script}\n}} catch {{ [Console]::Error.WriteLine($_.Exception.Message); exit 1 }}\n"
    );
    let utf16: Vec<u8> = full.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let encoded = b64(&utf16);
    run(
        &system32(r"WindowsPowerShell\v1.0\powershell.exe"),
        &["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", &encoded],
        None,
        env,
    )
}

/// What the read scripts print: `ConvertTo-Json -Compress` of a hashtable.
#[derive(Debug, Default, Deserialize)]
struct Read {
    stored: Option<u32>,
    live: Option<u32>,
    text: Option<String>,
}

fn ps_read(s: &Setting, item: Option<&str>, script: &str, env: &[(&str, &str)]) -> Result<Prior, String> {
    let out = ps(script, env)?;
    let r: Read = serde_json::from_str(&out).map_err(|_| format!("unexpected output reading {}: {out:.200}", s.location()))?;
    Ok(Prior { setting_id: s.id.into(), stored: r.stored, live: r.live, item: item.map(str::to_owned), text: r.text })
}

fn need<'a>(item: Option<&'a str>, s: &Setting) -> Result<&'a str, String> {
    item.ok_or_else(|| format!("{} needs an item", s.id))
}

/// A folder `win.search_exclude` may act on, checked again before any read or
/// write. Undo removes the rule even when the folder has since been deleted.
fn search_folder(item: &str) -> Result<&str, String> {
    if khandaq_os::search::excludable(item) {
        Ok(item)
    } else {
        Err("only a node_modules, target or .git folder on a local drive can be kept out of the index".into())
    }
}

// ------------------------------------------------------------------ registry

fn hklm() -> RegKey {
    RegKey::predef(HKEY_LOCAL_MACHINE)
}

fn not_found(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::NotFound
}

fn read_raw(root: &RegKey, key: &str, name: &str) -> Result<Option<RegValue<'static>>, String> {
    match root.open_subkey_with_flags(key, KEY_READ | KEY_WOW64_64KEY) {
        Err(e) if not_found(&e) => Ok(None),
        Err(e) => Err(e.to_string()),
        Ok(k) => match k.get_raw_value(name) {
            Err(e) if not_found(&e) => Ok(None),
            Err(e) => Err(e.to_string()),
            Ok(v) => Ok(Some(v)),
        },
    }
}

fn read_dword(root: &RegKey, key: &str, name: &str) -> Result<Option<u32>, String> {
    match read_raw(root, key, name)? {
        None => Ok(None),
        Some(v) if v.vtype == REG_DWORD && v.bytes.len() == 4 => {
            Ok(Some(u32::from_le_bytes([v.bytes[0], v.bytes[1], v.bytes[2], v.bytes[3]])))
        }
        // Someone stored it as another type; leave it to them.
        Some(v) => Err(format!("{name} holds a {:?}, not a number", v.vtype)),
    }
}

fn delete_value(root: &RegKey, key: &str, name: &str) -> Result<(), String> {
    match root.open_subkey_with_flags(key, KEY_WRITE | KEY_WOW64_64KEY) {
        Err(e) if not_found(&e) => Ok(()),
        Err(e) => Err(e.to_string()),
        Ok(k) => match k.delete_value(name) {
            Err(e) if !not_found(&e) => Err(e.to_string()),
            _ => Ok(()),
        },
    }
}

fn write_raw(root: &RegKey, key: &str, name: &str, v: &RegValue) -> Result<(), String> {
    let (k, _) = root.create_subkey_with_flags(key, KEY_READ | KEY_WRITE | KEY_WOW64_64KEY).map_err(|e| e.to_string())?;
    k.set_raw_value(name, v).map_err(|e| e.to_string())
}

fn write_dword(root: &RegKey, key: &str, name: &str, v: Option<u32>) -> Result<(), String> {
    match v {
        Some(v) => write_raw(root, key, name, &RegValue { bytes: v.to_le_bytes().to_vec().into(), vtype: REG_DWORD }),
        None => delete_value(root, key, name),
    }
}

fn reg_type(n: u32) -> Option<RegType> {
    use winreg::enums::*;
    Some(match n {
        0 => REG_NONE,
        1 => REG_SZ,
        2 => REG_EXPAND_SZ,
        3 => REG_BINARY,
        4 => REG_DWORD,
        7 => REG_MULTI_SZ,
        11 => REG_QWORD,
        _ => return None,
    })
}

/// A value of any type as `<type>:<hex bytes>`, for the journal.
fn encode_raw(v: &RegValue) -> String {
    let hex: String = v.bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!("{}:{hex}", v.vtype.clone() as u32)
}

fn decode_raw(s: &str) -> Result<RegValue<'static>, String> {
    let (t, hex) = s.split_once(':').ok_or("malformed journalled registry value")?;
    let vtype = t.parse().ok().and_then(reg_type).ok_or("unsupported registry type in the journal")?;
    if hex.len() % 2 != 0 {
        return Err("malformed journalled registry value".into());
    }
    let bytes = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    Ok(RegValue { bytes: bytes.into(), vtype })
}

/// REG_SZ text, without the terminating NUL.
fn sz_text(v: &RegValue) -> Option<String> {
    if v.vtype != winreg::enums::REG_SZ && v.vtype != winreg::enums::REG_EXPAND_SZ {
        return None;
    }
    let wide: Vec<u16> = v.bytes.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
    Some(String::from_utf16_lossy(&wide).trim_end_matches('\0').to_owned())
}

fn sz_value(text: &str) -> RegValue<'static> {
    let mut bytes: Vec<u8> = text.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect();
    bytes.shrink_to_fit();
    RegValue { bytes: bytes.into(), vtype: winreg::enums::REG_SZ }
}

/// A journalled text value with its original type: `live` carries
/// REG_EXPAND_SZ's number when that is what was there.
fn sz_prior_value(text: &str, live: Option<u32>) -> RegValue<'static> {
    let mut v = sz_value(text);
    if live == Some(REG_EXPAND_SZ as u32) {
        v.vtype = REG_EXPAND_SZ;
    }
    v
}

/// In a DWORD prior's `text`: how many trailing key levels did not exist
/// when it was journalled, so that the write creates them. (For REG_SZ the
/// count is `stored`, which that kind does not otherwise use.)
const NEW_KEYS: &str = "new-keys:";

fn new_keys_text(depth: u32) -> Option<String> {
    (depth > 0).then(|| format!("{NEW_KEYS}{depth}"))
}

fn new_keys_of(text: Option<&str>) -> u32 {
    text.and_then(|t| t.strip_prefix(NEW_KEYS)).and_then(|n| n.parse().ok()).unwrap_or(0)
}

/// How many trailing levels of `key` do not exist. 0 on any doubt, so
/// nothing is ever removed on a guess.
fn missing_levels(root: &RegKey, key: &str) -> u32 {
    let parts: Vec<&str> = key.split('\\').collect();
    for n in (1..=parts.len()).rev() {
        match root.open_subkey_with_flags(parts[..n].join("\\"), KEY_READ | KEY_WOW64_64KEY) {
            Ok(_) => return (parts.len() - n) as u32,
            Err(e) if not_found(&e) => {}
            Err(_) => return 0,
        }
    }
    parts.len() as u32
}

/// The keys a write created, deepest first; never the top level of a path.
fn created_keys(key: &str, depth: u32) -> Vec<String> {
    let parts: Vec<&str> = key.split('\\').collect();
    (0..(depth as usize).min(parts.len() - 1)).map(|i| parts[..parts.len() - i].join("\\")).collect()
}

/// Removes the keys a run created once they hold nothing. Best effort: a
/// key left behind is harmless, and one in use is someone else's now.
fn prune_created(root: &RegKey, key: &str, depth: u32) {
    for path in created_keys(key, depth) {
        let Ok(k) = root.open_subkey_with_flags(&path, KEY_READ | KEY_WOW64_64KEY) else { return };
        if k.enum_keys().next().is_some()
            || k.enum_values().next().is_some()
            || root.delete_subkey_with_flags(&path, KEY_WOW64_64KEY).is_err()
        {
            return;
        }
    }
}

/// `HKEY_USERS\<sid>`, which must be loaded (the user is signed in).
fn user_hive(sid: &str) -> Result<RegKey, String> {
    RegKey::predef(HKEY_USERS)
        .open_subkey_with_flags(sid, KEY_READ | KEY_WRITE)
        .map_err(|_| "this user's settings are not loaded; they must be signed in".to_owned())
}

/// Whether the driver store holds the published package `inf` (`oemNN.inf`).
pub(crate) fn driver_package_exists(inf: &str) -> bool {
    inf.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.')
        && hklm().open_subkey(format!(r"SYSTEM\DriverDatabase\DriverInfFiles\{inf}")).is_ok()
}

/// Removes a package from the driver store with `pnputil /delete-driver
/// <inf> /uninstall`, without `/force`: a package a device still uses is
/// refused rather than torn out. Returns pnputil's own report.
pub(crate) fn delete_driver_package(inf: &str) -> Result<String, String> {
    if !driver_package_exists(inf) {
        return Err(format!("{inf} is not in the driver store"));
    }
    let exe = system32("pnputil.exe");
    let out = Command::new(&exe)
        .args(["/delete-driver", inf, "/uninstall"])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("{}: {e}", exe.display()))?;
    let text = String::from_utf8_lossy(&out.stdout).lines().map(str::trim).filter(|l| !l.is_empty()).collect::<Vec<_>>().join(" ");
    if out.status.success() { Ok(text) } else { Err(if text.is_empty() { format!("pnputil failed ({})", out.status) } else { text }) }
}

/// The registry key of a kernel or file-system driver service. The name is
/// a plain service name, never a path.
fn driver_key(name: &str) -> Result<String, String> {
    if name.is_empty() || name.len() > 80 || !name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')) {
        return Err("that is not a driver service name".into());
    }
    Ok(format!(r"SYSTEM\CurrentControlSet\Services\{name}"))
}

/// The start type of the driver service at `key`; refuses anything that is not a kernel or file-system driver.
fn driver_start(key: &str) -> Result<u32, String> {
    match read_dword(&hklm(), key, "Type")? {
        Some(1 | 2) => {}
        Some(_) => return Err("that service is not a driver".into()),
        None => return Err("no driver service of that name is installed".into()),
    }
    Ok(read_dword(&hklm(), key, "Start")?.unwrap_or(3))
}

// -------------------------------------------------------------------- scripts

const SERVICE_READ: &str = r#"
$s = Get-Service -Name $env:KQ_NAME -ErrorAction SilentlyContinue
if (-not $s) { '{}'; return }
$k = Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$($s.Name)"
$notes = @()
if ($k.DelayedAutostart -eq 1) { $notes += 'delayed' }
# Stop-Service -Force also stops these; undo starts them again.
foreach ($d in @($s.DependentServices | Where-Object { $_.Status -eq 'Running' })) { $notes += "dep:$($d.Name)" }
$text = $null
if ($notes.Count) { $text = $notes -join "`n" }
@{ stored = [int]$k.Start; live = [int]($s.Status -eq 'Running'); text = $text } | ConvertTo-Json -Compress
"#;
const SERVICE_STOP: &str = "Stop-Service -Name $env:KQ_NAME -Force";
const SERVICE_START: &str = "Start-Service -Name $env:KQ_NAME";
const SERVICES_START: &str = r#"
foreach ($n in ($env:KQ_ITEMS -split "`n")) { if ($n -and (Get-Service -Name $n -ErrorAction SilentlyContinue)) { Start-Service -Name $n } }
"#;

const FEATURE_READ: &str = r#"
$f = Get-WindowsOptionalFeature -Online -FeatureName $env:KQ_NAME -ErrorAction SilentlyContinue
# A feature this Windows does not have counts as off.
$on = $f -and ([string]$f.State -in 'Enabled', 'EnablePending')
@{ stored = [int]$on } | ConvertTo-Json -Compress
"#;
const FEATURE_OFF: &str = "Disable-WindowsOptionalFeature -Online -FeatureName $env:KQ_NAME -NoRestart | Out-Null";
const FEATURE_ON: &str = "Enable-WindowsOptionalFeature -Online -FeatureName $env:KQ_NAME -All -NoRestart | Out-Null";

const FW_PROFILE_READ: &str = r#"
$p = Get-NetFirewallProfile -Name $env:KQ_NAME
@{ stored = [int]$p.Enabled; live = [int]$p.DefaultInboundAction } | ConvertTo-Json -Compress
"#;
const FW_PROFILE_WRITE: &str = "Set-NetFirewallProfile -Name $env:KQ_NAME -Enabled $env:KQ_ENABLED -DefaultInboundAction $env:KQ_INBOUND";

const FW_GROUP_READ: &str = r#"
$r = @(Get-NetFirewallRule -Group $env:KQ_NAME -Direction Inbound -ErrorAction SilentlyContinue | Where-Object { [string]$_.Enabled -eq 'True' })
$names = $null
if ($r.Count) { $names = ($r | ForEach-Object { $_.Name }) -join "`n" }
@{ stored = $r.Count; text = $names } | ConvertTo-Json -Compress
"#;
const FW_GROUP_OFF: &str = r#"
Get-NetFirewallRule -Group $env:KQ_NAME -Direction Inbound -ErrorAction SilentlyContinue | Where-Object { [string]$_.Enabled -eq 'True' } | Disable-NetFirewallRule
"#;
const FW_RULES_ON: &str = r#"
foreach ($n in ($env:KQ_ITEMS -split "`n")) { if ($n -and (Get-NetFirewallRule -Name $n -ErrorAction SilentlyContinue)) { Enable-NetFirewallRule -Name $n } }
"#;
const FW_RULES_MISSING: &str = r#"
foreach ($n in ($env:KQ_ITEMS -split "`n")) { if ($n -and -not (Get-NetFirewallRule -Name $n -ErrorAction SilentlyContinue)) { $n } }
"#;

const FW_RULE_READ: &str = r#"
$r = Get-NetFirewallRule -Name $env:KQ_ITEM -ErrorAction SilentlyContinue
if (-not $r) { '{}'; return }
@{ stored = [int]([string]$r.Enabled -eq 'True') } | ConvertTo-Json -Compress
"#;
const FW_RULE_OFF: &str = "Disable-NetFirewallRule -Name $env:KQ_ITEM";
const FW_RULE_ON: &str = "Enable-NetFirewallRule -Name $env:KQ_ITEM";

const MP_PREF_READ: &str = r#"
$v = (Get-MpPreference).($env:KQ_NAME)
@{ stored = [int][bool]$v } | ConvertTo-Json -Compress
"#;
const MP_PREF_WRITE: &str = r#"
$p = @{}; $p[$env:KQ_NAME] = [bool][int]$env:KQ_VALUE
Set-MpPreference @p
"#;
const MP_LEVEL_READ: &str = r#"
$v = (Get-MpPreference).($env:KQ_NAME)
if ($null -eq $v) { '{}'; return }
@{ stored = [int]$v } | ConvertTo-Json -Compress
"#;
const MP_LEVEL_WRITE: &str = r#"
$p = @{}; $p[$env:KQ_NAME] = [int]$env:KQ_VALUE
Set-MpPreference @p
"#;
const MP_EXCL_READ: &str = r#"
$l = @((Get-MpPreference).($env:KQ_NAME))
$text = $null; $stored = $null
if ($l -contains $env:KQ_ITEM) { $stored = 1 }
@{ stored = $stored; text = $text } | ConvertTo-Json -Compress
"#;
const MP_EXCL_REMOVE: &str = "$p = @{}; $p[$env:KQ_NAME] = $env:KQ_ITEM; Remove-MpPreference @p";
const MP_EXCL_ADD: &str = "$p = @{}; $p[$env:KQ_NAME] = $env:KQ_ITEM; Add-MpPreference @p";

const ACCOUNT_READ: &str = r#"
$u = Get-LocalUser | Where-Object { $_.SID.Value -like 'S-1-5-21-*' -and $_.SID.Value.EndsWith("-$env:KQ_RID") }
if (-not $u) { '{}'; return }
@{ stored = [int]$u.Enabled } | ConvertTo-Json -Compress
"#;
const ACCOUNT_WRITE: &str = r#"
$u = Get-LocalUser | Where-Object { $_.SID.Value -like 'S-1-5-21-*' -and $_.SID.Value.EndsWith("-$env:KQ_RID") }
if (-not $u) { throw 'the account does not exist' }
if ($env:KQ_VALUE -eq '1') { Enable-LocalUser -SID $u.SID } else { Disable-LocalUser -SID $u.SID }
"#;

const WIFI_READ: &str = r#"
# With the service stopped every profile would look deleted.
if ((Get-Service -Name WlanSvc -ErrorAction SilentlyContinue).Status -ne 'Running') { throw 'the WLAN AutoConfig service is not running' }
$d = Join-Path $env:TEMP ('kq-wlan-' + [guid]::NewGuid())
New-Item -ItemType Directory -Path $d | Out-Null
try {
    & "$env:SystemRoot\System32\netsh.exe" wlan export profile "name=$env:KQ_ITEM" "folder=$d" | Out-Null
    $x = Get-ChildItem -LiteralPath $d -Filter *.xml | Select-Object -First 1
    if (-not $x) { '{}'; return }
    $mode = ([xml](Get-Content -Raw -LiteralPath $x.FullName)).WLANProfile.connectionMode
    @{ stored = [int]($mode -ne 'manual') } | ConvertTo-Json -Compress
} finally { Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue }
"#;
const WIFI_WRITE: &str = r#"
& "$env:SystemRoot\System32\netsh.exe" wlan set profileparameter "name=$env:KQ_ITEM" "connectionmode=$env:KQ_MODE" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "netsh could not change the Wi-Fi profile ($LASTEXITCODE)" }
"#;

const CERT_READ: &str = r#"
$c = Get-Item -LiteralPath "Cert:\LocalMachine\Root\$env:KQ_ITEM" -ErrorAction SilentlyContinue
if (-not $c) { '{}'; return }
@{ stored = 1; text = [Convert]::ToBase64String($c.RawData) } | ConvertTo-Json -Compress
"#;
const CERT_REMOVE: &str = r#"
$c = Get-Item -LiteralPath "Cert:\LocalMachine\Root\$env:KQ_ITEM"
[IO.File]::WriteAllBytes($env:KQ_BACKUP, $c.RawData)
Remove-Item -LiteralPath "Cert:\LocalMachine\Root\$env:KQ_ITEM"
"#;
const CERT_ADD: &str = r#"
$c = [Security.Cryptography.X509Certificates.X509Certificate2]::new([Convert]::FromBase64String($env:KQ_TEXT))
if ($c.Thumbprint -ne $env:KQ_ITEM) { throw 'the journalled certificate does not match its thumbprint' }
$s = [Security.Cryptography.X509Certificates.X509Store]::new('Root', 'LocalMachine')
$s.Open('ReadWrite'); try { $s.Add($c) } finally { $s.Close() }
"#;

const GUARD_OTHER_ADMIN: &str = r#"
$sids = @()
try {
    $sids = @(Get-LocalGroupMember -SID 'S-1-5-32-544' | ForEach-Object { $_.SID.Value })
} catch {
    # Get-LocalGroupMember fails on groups with orphaned members; ask ADSI by the group's own SID.
    $name = (New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544').Translate([Security.Principal.NTAccount]).Value.Split('\')[-1]
    $g = [ADSI]"WinNT://./$name,group"
    $sids = @($g.Invoke('Members') | ForEach-Object {
        (New-Object Security.Principal.SecurityIdentifier([byte[]]$_.GetType().InvokeMember('objectSid', 'GetProperty', $null, $_, $null), 0)).Value
    })
}
@(Get-LocalUser | Where-Object { $_.Enabled -and $sids -contains $_.SID.Value -and -not $_.SID.Value.EndsWith('-500') }).Count
"#;
const GUARD_REMOTE_SESSION: &str = r#"
@(Get-CimInstance Win32_LogonSession -Filter 'LogonType = 10' | Where-Object {
    @(Get-CimAssociatedInstance -InputObject $_ -ResultClassName Win32_Process -ErrorAction SilentlyContinue).Count -gt 0
}).Count
"#;
const GUARD_LSA: &str = r#"
$since = (Get-Date).AddDays(-30)
@(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-CodeIntegrity/Operational'; Id = 3033, 3063, 3065, 3066; StartTime = $since } -ErrorAction SilentlyContinue |
    Where-Object { $_.Message -match 'lsass' -or $_.Id -in 3065, 3066 }).Count
"#;
const GUARD_VBS: &str = r#"
$d = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard
[int]($d.AvailableSecurityProperties -contains 1)
"#;

fn count(script: &str) -> Result<u32, String> {
    let out = ps(script, &[])?;
    out.lines().last().unwrap_or("").trim().parse().map_err(|_| format!("unexpected pre-check output: {out:.200}"))
}

// ------------------------------------------------------------------- auditpol

/// The `Setting Value` of one subcategory, from `auditpol /backup` (whose
/// CSV has the number; `/get` only has words in the display language).
fn audit_read(guid: &str) -> Result<u32, String> {
    let file = std::env::temp_dir().join(format!("kq-audit-{}.csv", crate::actions::new_id()));
    let path = file.to_string_lossy().into_owned();
    let result = run(&system32("auditpol.exe"), &["/backup", &format!("/file:{path}")], None, &[]).and_then(|_| {
        let bytes = std::fs::read(&file).map_err(|e| e.to_string())?;
        Ok(parse_audit_backup(&decode_text(&bytes), guid))
    });
    let _ = std::fs::remove_file(&file);
    result
}

/// UTF-16 (with BOM) or UTF-8 text.
fn decode_text(bytes: &[u8]) -> String {
    if bytes.starts_with(&[0xff, 0xfe]) {
        let wide: Vec<u16> = bytes[2..].as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
        String::from_utf16_lossy(&wide)
    } else {
        String::from_utf8_lossy(bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(bytes)).into_owned()
    }
}

/// The last field of the row naming `guid`; 0 (no auditing) when absent.
pub(crate) fn parse_audit_backup(csv: &str, guid: &str) -> u32 {
    csv.lines()
        .find(|l| l.to_ascii_uppercase().contains(&guid.to_ascii_uppercase()))
        .and_then(|l| l.trim().rsplit(',').next())
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0)
}

fn audit_write(guid: &str, value: u32) -> Result<(), String> {
    let flag = |bit| if value & bit != 0 { "enable" } else { "disable" };
    run(
        &system32("auditpol.exe"),
        &["/set", &format!("/subcategory:{guid}"), &format!("/success:{}", flag(1)), &format!("/failure:{}", flag(2))],
        None,
        &[],
    )
    .map(drop)
}

// ---------------------------------------------------------------------- hosts

/// Active entries that are not localhost: what the reset removes.
pub(crate) fn hosts_entries(text: &str) -> usize {
    text.lines().map(|l| l.split('#').next().unwrap_or("").trim()).filter(|l| !l.is_empty() && !is_localhost_line(l)).count()
}

fn is_localhost_line(l: &str) -> bool {
    let mut parts = l.split_whitespace();
    let addr = parts.next().unwrap_or("");
    let names: Vec<&str> = parts.collect();
    matches!(addr, "127.0.0.1" | "::1") && !names.is_empty() && names.iter().all(|n| n.eq_ignore_ascii_case("localhost"))
}

/// The file with only comments, blank lines and localhost lines kept.
pub(crate) fn hosts_reset(text: &str) -> String {
    let nl = if text.contains("\r\n") { "\r\n" } else { "\n" };
    let mut out: Vec<&str> = text
        .lines()
        .filter(|l| {
            let active = l.split('#').next().unwrap_or("").trim();
            active.is_empty() || is_localhost_line(active)
        })
        .collect();
    while out.last().is_some_and(|l| l.trim().is_empty()) {
        out.pop();
    }
    let mut s = out.join(nl);
    s.push_str(nl);
    s
}

fn b64(bytes: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for c in bytes.chunks(3) {
        let n = (u32::from(c[0]) << 16) | (u32::from(*c.get(1).unwrap_or(&0)) << 8) | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                s.push(A[(n >> (18 - 6 * i)) as usize & 63] as char);
            } else {
                s.push('=');
            }
        }
    }
    s
}

fn unb64(s: &str) -> Result<Vec<u8>, String> {
    let val = |c: u8| -> Result<u32, String> {
        Ok(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return Err("malformed journalled file".into()),
        } as u32)
    };
    let s = s.trim_end_matches('=').as_bytes();
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    for c in s.chunks(4) {
        let mut n = 0u32;
        for (i, b) in c.iter().enumerate() {
            n |= val(*b)? << (18 - 6 * i);
        }
        for i in 0..c.len().saturating_sub(1) {
            out.push((n >> (16 - 8 * i)) as u8);
        }
    }
    Ok(out)
}

/// A service prior's `text`: lines of `delayed` and `dep:<name>`. Returns
/// whether it was delayed-start and its running dependents, in the order to
/// start them (Windows lists the outermost dependents first).
fn service_notes(text: Option<&str>) -> (bool, Vec<&str>) {
    let lines = || text.unwrap_or("").lines().map(str::trim);
    let mut deps: Vec<&str> = lines().filter_map(|l| l.strip_prefix("dep:")).filter(|d| !d.is_empty()).collect();
    deps.reverse();
    (lines().any(|l| l == "delayed"), deps)
}

/// The `sc config start=` word for a start type; `None` for boot and system
/// start, which only the registry value can set.
fn sc_start_mode(start: u32, delayed: bool) -> Result<Option<&'static str>, String> {
    Ok(match (start, delayed) {
        (0 | 1, _) => None,
        (2, true) => Some("delayed-auto"),
        (2, false) => Some("auto"),
        (3, _) => Some("demand"),
        (4, _) => Some("disabled"),
        _ => return Err(format!("unsupported start type {start}")),
    })
}

impl System {
    fn backup(&self, name: &str, bytes: &[u8]) -> Result<PathBuf, String> {
        std::fs::create_dir_all(&self.backups).map_err(|e| format!("{}: {e}", self.backups.display()))?;
        let path = self.backups.join(format!("{}-{name}", khandaq_time::UtcTimestamp::now().strftime("%Y%m%dT%H%M%S")));
        std::fs::write(&path, bytes).map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(path)
    }
}

impl SettingStore for System {
    fn read(&self, s: &Setting, item: Option<&str>) -> Result<Prior, String> {
        let prior = |stored, text| Ok(Prior { setting_id: s.id.into(), stored, live: None, item: item.map(str::to_owned), text });
        match s.target {
            Target::Registry { key, name } => {
                let v = read_dword(&hklm(), key, name)?;
                prior(v, v.is_none().then(|| new_keys_text(missing_levels(&hklm(), key))).flatten())
            }
            Target::RegistrySz { key, name, .. } => match read_raw(&hklm(), key, name)? {
                None => prior(Some(missing_levels(&hklm(), key)).filter(|d| *d > 0), None),
                Some(v) => match sz_text(&v) {
                    Some(t) => {
                        prior(None, Some(t)).map(|p: Prior| Prior { live: (v.vtype == REG_EXPAND_SZ).then_some(REG_EXPAND_SZ as u32), ..p })
                    }
                    None => Err(format!("{name} holds a {:?}, not text", v.vtype)),
                },
            },
            Target::RegistryDelete { key, name } => prior(None, read_raw(&hklm(), key, name)?.map(|v| encode_raw(&v))),
            Target::UserRegistry { key, name } => {
                let hive = user_hive(need(item, s)?)?;
                let v = read_dword(&hive, key, name)?;
                prior(v, v.is_none().then(|| new_keys_text(missing_levels(&hive, key))).flatten())
            }
            Target::Service { name } => ps_read(s, item, SERVICE_READ, &[("KQ_NAME", name)]),
            Target::DriverService => {
                let key = driver_key(need(item, s)?)?;
                prior(Some(driver_start(&key)?), None)
            }
            Target::OptionalFeature { name } => ps_read(s, item, FEATURE_READ, &[("KQ_NAME", name)]),
            Target::FirewallProfile { profile } => ps_read(s, item, FW_PROFILE_READ, &[("KQ_NAME", profile)]),
            Target::FirewallRuleGroup { group } => ps_read(s, item, FW_GROUP_READ, &[("KQ_NAME", group)]),
            Target::FirewallRule => ps_read(s, item, FW_RULE_READ, &[("KQ_ITEM", need(item, s)?)]),
            Target::MpPreference { name } => ps_read(s, item, MP_PREF_READ, &[("KQ_NAME", name)]),
            Target::MpPreferenceLevel { name } => ps_read(s, item, MP_LEVEL_READ, &[("KQ_NAME", name)]),
            Target::MpExclusion { list } => ps_read(s, item, MP_EXCL_READ, &[("KQ_NAME", list), ("KQ_ITEM", need(item, s)?)]),
            Target::AuditPol { guid } => prior(Some(audit_read(guid)?), None),
            Target::LocalAccount { rid } => ps_read(s, item, ACCOUNT_READ, &[("KQ_RID", &rid.to_string())]),
            Target::WifiProfile => ps_read(s, item, WIFI_READ, &[("KQ_ITEM", need(item, s)?)]),
            Target::RootCertificate => ps_read(s, item, CERT_READ, &[("KQ_ITEM", need(item, s)?)]),
            Target::HostsFile => {
                let bytes = std::fs::read(hosts_path()).map_err(|e| format!("hosts: {e}"))?;
                if bytes.len() > MAX_HOSTS {
                    return Err("the hosts file is larger than 1 MB; review it by hand".into());
                }
                let n = hosts_entries(&String::from_utf8_lossy(&bytes)) as u32;
                prior(Some(n), Some(b64(&bytes)))
            }
            Target::RegistryEachSubkey { .. }
            | Target::RegistryIfPresent { .. }
            | Target::RegistryDeleteItem { .. }
            | Target::UserRegistryDelete { .. }
            | Target::UserRegistryValues { .. }
            | Target::MpAsrRules { .. }
            | Target::WifiProfileRemove
            | Target::AccountPasswordRequired => extra::read(s, item),
            Target::PowerScheme { guid } => {
                let active = khandaq_os::power::active_scheme()?;
                prior(Some(u32::from(active.eq_ignore_ascii_case(guid))), Some(active))
            }
            Target::SearchScopeExclude => {
                let folder = search_folder(need(item, s)?)?;
                prior(Some(u32::from(khandaq_os::search::scope::included(folder)?)), None)
            }
            Target::Sysctl { .. }
            | Target::MacPreference { .. }
            | Target::MacFirewall { .. }
            | Target::MacGatekeeper
            | Target::MacService { .. } => Err("not a Windows setting".into()),
        }
    }

    fn write(&self, s: &Setting, to: &Prior) -> Result<(), String> {
        let item = to.item.as_deref();
        match s.target {
            Target::Registry { key, name } => {
                write_dword(&hklm(), key, name, to.stored)?;
                if to.stored.is_none() {
                    prune_created(&hklm(), key, new_keys_of(to.text.as_deref()));
                }
                Ok(())
            }
            Target::RegistrySz { key, name, .. } => match &to.text {
                Some(t) => write_raw(&hklm(), key, name, &sz_prior_value(t, to.live)),
                None => {
                    delete_value(&hklm(), key, name)?;
                    prune_created(&hklm(), key, to.stored.unwrap_or(0));
                    Ok(())
                }
            },
            Target::RegistryDelete { key, name } => match &to.text {
                Some(raw) => write_raw(&hklm(), key, name, &decode_raw(raw)?),
                None => delete_value(&hklm(), key, name),
            },
            Target::UserRegistry { key, name } => {
                let hive = user_hive(need(item, s)?)?;
                write_dword(&hive, key, name, to.stored)?;
                if to.stored.is_none() {
                    prune_created(&hive, key, new_keys_of(to.text.as_deref()));
                }
                Ok(())
            }
            Target::Service { name } => {
                let Some(start) = to.stored else { return Ok(()) };
                if to.live == Some(0) {
                    ps(SERVICE_STOP, &[("KQ_NAME", name)])?;
                }
                let (delayed, dependents) = service_notes(to.text.as_deref());
                match sc_start_mode(start, delayed)? {
                    Some(mode) => run(&system32("sc.exe"), &["config", name, "start=", mode], None, &[]).map(drop)?,
                    // sc refuses boot and system start for anything but a driver.
                    None => write_dword(&hklm(), &driver_key(name)?, "Start", Some(start))?,
                }
                if to.live == Some(1) {
                    ps(SERVICE_START, &[("KQ_NAME", name)])?;
                    if !dependents.is_empty() {
                        ps(SERVICES_START, &[("KQ_ITEMS", &dependents.join("\n"))])?;
                    }
                }
                Ok(())
            }
            Target::DriverService => {
                let key = driver_key(need(item, s)?)?;
                let now = driver_start(&key)?;
                let Some(start) = to.stored else { return Ok(()) };
                if start > 4 {
                    return Err(format!("unsupported start type {start}"));
                }
                // Disabling a boot-start driver can stop Windows starting.
                if start == 4 && now == 0 {
                    return Err("this driver loads at boot; disabling it could stop Windows starting".into());
                }
                write_dword(&hklm(), &key, "Start", Some(start))
            }
            Target::OptionalFeature { name } => {
                let now = self.read(s, None)?;
                match to.stored {
                    Some(v) if now.stored == Some(v) => Ok(()),
                    Some(0) => ps(FEATURE_OFF, &[("KQ_NAME", name)]).map(drop),
                    Some(_) => ps(FEATURE_ON, &[("KQ_NAME", name)]).map(drop),
                    None => Ok(()),
                }
            }
            Target::FirewallProfile { profile } => {
                let enabled = match to.stored {
                    Some(1) => "True",
                    Some(0) => "False",
                    _ => "NotConfigured",
                };
                let inbound = match to.live {
                    Some(2) => "Allow",
                    Some(4) => "Block",
                    _ => "NotConfigured",
                };
                ps(FW_PROFILE_WRITE, &[("KQ_NAME", profile), ("KQ_ENABLED", enabled), ("KQ_INBOUND", inbound)]).map(drop)
            }
            Target::FirewallRuleGroup { group } => match to.stored {
                Some(0) | None => ps(FW_GROUP_OFF, &[("KQ_NAME", group)]).map(drop),
                // Undo: turn back on exactly the rules that were on.
                Some(_) => ps(FW_RULES_ON, &[("KQ_ITEMS", to.text.as_deref().unwrap_or(""))]).map(drop),
            },
            Target::FirewallRule => {
                let script = if to.stored == Some(0) { FW_RULE_OFF } else { FW_RULE_ON };
                ps(script, &[("KQ_ITEM", need(item, s)?)]).map(drop)
            }
            Target::MpPreferenceLevel { name } => {
                let v = to.stored.unwrap_or(0).min(2).to_string();
                ps(MP_LEVEL_WRITE, &[("KQ_NAME", name), ("KQ_VALUE", &v)]).map(drop)
            }
            Target::MpPreference { name } => {
                let v = to.stored.unwrap_or(0).min(1).to_string();
                ps(MP_PREF_WRITE, &[("KQ_NAME", name), ("KQ_VALUE", &v)]).map(drop)
            }
            Target::MpExclusion { list } => {
                let script = if to.stored.is_some() { MP_EXCL_ADD } else { MP_EXCL_REMOVE };
                ps(script, &[("KQ_NAME", list), ("KQ_ITEM", need(item, s)?)]).map(drop)
            }
            Target::AuditPol { guid } => audit_write(guid, to.stored.unwrap_or(0)),
            Target::LocalAccount { rid } => match to.stored {
                Some(v) => ps(ACCOUNT_WRITE, &[("KQ_RID", &rid.to_string()), ("KQ_VALUE", if v == 0 { "0" } else { "1" })]).map(drop),
                None => Ok(()),
            },
            Target::WifiProfile => {
                let mode = if to.stored == Some(0) { "manual" } else { "auto" };
                ps(WIFI_WRITE, &[("KQ_ITEM", need(item, s)?), ("KQ_MODE", mode)]).map(drop)
            }
            Target::RootCertificate => {
                let thumb = need(item, s)?;
                match &to.text {
                    None => {
                        let backup =
                            self.backups.join(format!("{}-{thumb}.cer", khandaq_time::UtcTimestamp::now().strftime("%Y%m%dT%H%M%S")));
                        std::fs::create_dir_all(&self.backups).map_err(|e| e.to_string())?;
                        ps(CERT_REMOVE, &[("KQ_ITEM", thumb), ("KQ_BACKUP", &backup.to_string_lossy())]).map(drop)
                    }
                    Some(der) => ps(CERT_ADD, &[("KQ_ITEM", thumb), ("KQ_TEXT", der)]).map(drop),
                }
            }
            Target::HostsFile => {
                let path = hosts_path();
                let bytes = match &to.text {
                    Some(saved) => unb64(saved)?,
                    None => {
                        let now = std::fs::read(&path).map_err(|e| format!("hosts: {e}"))?;
                        self.backup("hosts", &now)?;
                        hosts_reset(&String::from_utf8_lossy(&now)).into_bytes()
                    }
                };
                std::fs::write(&path, bytes).map_err(|e| format!("hosts: {e}"))
            }
            Target::RegistryEachSubkey { .. }
            | Target::RegistryIfPresent { .. }
            | Target::RegistryDeleteItem { .. }
            | Target::UserRegistryDelete { .. }
            | Target::UserRegistryValues { .. }
            | Target::MpAsrRules { .. }
            | Target::WifiProfileRemove
            | Target::AccountPasswordRequired => extra::write(s, to),
            // The fix makes `guid` active; undo switches back to the plan journalled as text.
            Target::PowerScheme { guid } => match (to.stored, to.text.as_deref()) {
                (Some(1), _) => khandaq_os::power::set_active_scheme(guid),
                (_, Some(prev)) => khandaq_os::power::set_active_scheme(prev),
                _ => Err("no power plan recorded to switch back to".into()),
            },
            // 0: add the exclusion rule; 1 (undo): remove that rule again.
            Target::SearchScopeExclude => {
                let folder = search_folder(need(item, s)?)?;
                match to.stored {
                    Some(0) if !khandaq_os::storage::walk::is_dir(std::path::Path::new(folder)) => {
                        Err(format!("{folder} no longer exists"))
                    }
                    Some(0) => khandaq_os::search::scope::exclude(folder),
                    _ => khandaq_os::search::scope::remove_rule(folder),
                }
            }
            Target::Sysctl { .. }
            | Target::MacPreference { .. }
            | Target::MacFirewall { .. }
            | Target::MacGatekeeper
            | Target::MacService { .. } => Err("not a Windows setting".into()),
        }
    }

    fn missing(&self, s: &Setting, to: &Prior) -> Vec<String> {
        match s.target {
            Target::FirewallRuleGroup { .. } => to
                .text
                .as_deref()
                .filter(|names| !names.is_empty())
                .and_then(|names| ps(FW_RULES_MISSING, &[("KQ_ITEMS", names)]).ok())
                .map(|out| out.lines().map(str::trim).filter(|l| !l.is_empty()).map(str::to_owned).collect())
                .unwrap_or_default(),
            Target::DriverService => match to.item.as_deref().map(driver_key) {
                Some(Ok(key)) if matches!(read_dword(&hklm(), &key, "Type"), Ok(None)) => to.item.iter().cloned().collect(),
                _ => Vec::new(),
            },
            _ => item_gone(self, s, to),
        }
    }

    fn managed(&self, s: &Setting) -> bool {
        s.policy.iter().any(|(key, name)| read_raw(&hklm(), key, name).ok().flatten().is_some())
    }

    fn check(&self, guard: Guard) -> Result<(), String> {
        match guard {
            Guard::OtherAdminEnabled => match count(GUARD_OTHER_ADMIN)? {
                0 => Err("No other enabled local administrator was found. Create one and sign in with it first, so this computer cannot be locked out.".into()),
                _ => Ok(()),
            },
            Guard::NoRemoteSession => match count(GUARD_REMOTE_SESSION)? {
                0 => Ok(()),
                _ => Err("Someone is signed in over Remote Desktop. Change this at the computer itself, so nobody is cut off.".into()),
            },
            Guard::LsaPluginsCompatible => match count(GUARD_LSA)? {
                0 => Ok(()),
                n => Err(format!("Code Integrity logged {n} LSA plug-in or driver problem(s) in the last 30 days; protected LSA would block them. Review Event Viewer > Microsoft > Windows > CodeIntegrity first.")),
            },
            Guard::VbsCapable => match count(GUARD_VBS)? {
                0 => Err("This computer's processor or firmware cannot run virtualization-based security, so memory integrity cannot be turned on.".into()),
                _ => Ok(()),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_values_round_trip() {
        let v = RegValue { bytes: vec![0x18, 0, 0, 0, 3].into(), vtype: winreg::enums::REG_BINARY };
        let s = encode_raw(&v);
        assert_eq!(s, "3:1800000003");
        let back = decode_raw(&s).unwrap();
        assert_eq!((back.vtype, back.bytes.to_vec()), (v.vtype, v.bytes.to_vec()));
        assert!(decode_raw("99:00").is_err());
        assert!(decode_raw("3:0").is_err());
        assert_eq!(sz_text(&sz_value("*")).as_deref(), Some("*"));
    }

    #[test]
    fn expandable_text_keeps_its_type() {
        let back = sz_prior_value(r"%SystemRoot%\x", Some(REG_EXPAND_SZ as u32));
        assert_eq!(back.vtype, REG_EXPAND_SZ);
        assert_eq!(sz_text(&back).as_deref(), Some(r"%SystemRoot%\x"));
        assert_eq!(sz_prior_value("x", None).vtype, winreg::enums::REG_SZ);
    }

    #[test]
    fn service_notes_and_start_types() {
        assert_eq!(service_notes(None), (false, vec![]));
        assert_eq!(service_notes(Some("delayed")), (true, vec![]), "journals from before dependents were recorded");
        assert_eq!(service_notes(Some("delayed\ndep:Outer\ndep:Inner")), (true, vec!["Inner", "Outer"]));
        assert_eq!(service_notes(Some("dep:Fax")), (false, vec!["Fax"]));
        assert_eq!(sc_start_mode(0, false), Ok(None));
        assert_eq!(sc_start_mode(1, true), Ok(None));
        assert_eq!(sc_start_mode(2, true), Ok(Some("delayed-auto")));
        assert_eq!(sc_start_mode(2, false), Ok(Some("auto")));
        assert_eq!(sc_start_mode(3, false), Ok(Some("demand")));
        assert_eq!(sc_start_mode(4, false), Ok(Some("disabled")));
        assert!(sc_start_mode(5, false).is_err());
    }

    #[test]
    fn created_keys_go_deepest_first_and_keep_the_top_level() {
        assert_eq!(created_keys(r"SOFTWARE\Policies\A\B", 2), [r"SOFTWARE\Policies\A\B", r"SOFTWARE\Policies\A"]);
        assert!(created_keys(r"SOFTWARE\A", 0).is_empty());
        assert_eq!(created_keys(r"SOFTWARE\A", 9), [r"SOFTWARE\A"], "never SOFTWARE itself");
        assert_eq!(new_keys_of(new_keys_text(3).as_deref()), 3);
        assert_eq!(new_keys_text(0), None);
        assert_eq!(new_keys_of(Some("other")), 0);
        assert_eq!(new_keys_of(None), 0);
    }

    #[test]
    fn audit_backup_is_read_by_guid() {
        let csv = "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value\r\n\
                   PC,System,Prozesserstellung,{0cce922b-69ae-11d9-bed3-505054503030},Erfolg,,1\r\n\
                   PC,System,Anmelden,{0CCE9215-69AE-11D9-BED3-505054503030},Erfolg und Fehler,,3\r\n";
        assert_eq!(parse_audit_backup(csv, "{0CCE922B-69AE-11D9-BED3-505054503030}"), 1);
        assert_eq!(parse_audit_backup(csv, "{0CCE9215-69AE-11D9-BED3-505054503030}"), 3);
        assert_eq!(parse_audit_backup(csv, "{0CCE9999-69AE-11D9-BED3-505054503030}"), 0);
    }

    #[test]
    fn hosts_reset_keeps_comments_and_localhost() {
        let text =
            "# Copyright\r\n127.0.0.1 localhost\r\n::1 localhost\r\n10.0.0.9 www.bank.example # bad\r\n\r\n0.0.0.0 telemetry.example\r\n";
        assert_eq!(hosts_entries(text), 2);
        let reset = hosts_reset(text);
        assert_eq!(reset, "# Copyright\r\n127.0.0.1 localhost\r\n::1 localhost\r\n");
        assert_eq!(hosts_entries(&reset), 0);
        assert_eq!(hosts_entries("127.0.0.1 localhost evil.example"), 1, "a localhost line that also names another host counts");
    }

    #[test]
    fn base64_round_trips() {
        for n in 0..10 {
            let bytes: Vec<u8> = (0..n).map(|i| (i * 37 + 5) as u8).collect();
            assert_eq!(unb64(&b64(&bytes)).unwrap(), bytes, "{n}");
        }
        assert_eq!(b64(b"hosts"), "aG9zdHM=");
        assert!(unb64("a$==").is_err());
    }

    /// Reads every non-item setting on this machine without writing. Run by
    /// hand: `cargo test -p khandaq-agent settings_win -- --ignored --nocapture`.
    #[test]
    #[ignore = "reads the live system"]
    fn live_read_every_setting() {
        let store = System::new(std::env::temp_dir().join("kq-backups"));
        for s in
            khandaq_core::expert::profiles::SETTINGS.iter().filter(|s| s.family == khandaq_core::OsFamily::Windows && !s.target.per_item())
        {
            match store.read(s, None) {
                Ok(p) => println!("{:28} {:40} satisfied={} managed={}", s.id, s.show(&p), s.satisfied(&p), store.managed(s)),
                Err(e) => println!("{:28} ERROR {e}", s.id),
            }
        }
    }
}
