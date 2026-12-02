//! Target kinds added for fixes that write several values as one unit, or
//! that only act when something is present. Same rules as the parent module:
//! every read journals enough to put the old state back, scripts are
//! constants, and variable parts reach them as `KQ_*` environment variables.
//!
//! The multi-value kinds journal `stored` = how many values differ from what
//! the setting wants, and `text` = one line per differing value. Applying
//! writes the wanted value; undo writes back exactly the journalled lines
//! (`-` meaning "was not set"), so a value that was already right, or a new
//! interface that appeared since, is left alone.

use super::*;

const ASR_READ: &str = r#"
$p = Get-MpPreference
@{ ids = @($p.AttackSurfaceReductionRules_Ids | ForEach-Object { [string]$_ }); actions = @($p.AttackSurfaceReductionRules_Actions | ForEach-Object { [int]$_ }) } | ConvertTo-Json -Compress
"#;
const ASR_ADD: &str = r#"
Add-MpPreference -AttackSurfaceReductionRules_Ids ($env:KQ_IDS -split ',') -AttackSurfaceReductionRules_Actions ($env:KQ_ACTIONS -split ',')
"#;
const ASR_REMOVE: &str = "Remove-MpPreference -AttackSurfaceReductionRules_Ids ($env:KQ_IDS -split ',')";

const WIFI_EXPORT: &str = r#"
$d = Join-Path $env:TEMP ('kq-wlan-' + [guid]::NewGuid())
New-Item -ItemType Directory -Path $d | Out-Null
try {
    & "$env:SystemRoot\System32\netsh.exe" wlan export profile "name=$env:KQ_ITEM" "folder=$d" | Out-Null
    $x = Get-ChildItem -LiteralPath $d -Filter *.xml | Select-Object -First 1
    if (-not $x) { '{}'; return }
    @{ stored = 1; text = (Get-Content -Raw -LiteralPath $x.FullName) } | ConvertTo-Json -Compress
} finally { Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue }
"#;
const WIFI_DELETE: &str = r#"
& "$env:SystemRoot\System32\netsh.exe" wlan delete profile "name=$env:KQ_ITEM" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "netsh could not forget the Wi-Fi profile ($LASTEXITCODE)" }
"#;
const WIFI_ADD: &str = r#"
$f = Join-Path $env:TEMP ('kq-wlan-' + [guid]::NewGuid() + '.xml')
[IO.File]::WriteAllText($f, $env:KQ_TEXT)
try {
    & "$env:SystemRoot\System32\netsh.exe" wlan add profile "filename=$f" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "netsh could not restore the Wi-Fi profile ($LASTEXITCODE)" }
} finally { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue }
"#;

const ACCOUNT_PASSWORD_READ: &str = r#"
$u = Get-LocalUser -Name $env:KQ_ITEM -ErrorAction SilentlyContinue
if (-not $u) { '{}'; return }
@{ stored = [int][bool]$u.PasswordRequired } | ConvertTo-Json -Compress
"#;

/// What the ASR read script prints.
#[derive(Debug, Default, Deserialize)]
struct AsrRead {
    #[serde(default)]
    ids: Vec<String>,
    #[serde(default)]
    actions: Vec<u32>,
}

/// One journalled line, `<what>=<number or ->`.
fn saved_line(what: &str, v: Option<u32>) -> String {
    match v {
        Some(v) => format!("{what}={v}"),
        None => format!("{what}=-"),
    }
}

fn parse_line(line: &str) -> Result<(&str, Option<u32>), String> {
    let bad = || "malformed journalled value".to_owned();
    let (what, v) = line.rsplit_once('=').ok_or_else(bad)?;
    if what.is_empty() {
        return Err(bad());
    }
    Ok((what, if v == "-" { None } else { Some(v.parse().map_err(|_| bad())?) }))
}

fn joined(lines: Vec<String>) -> Option<String> {
    (!lines.is_empty()).then(|| lines.join("\n"))
}

fn subkeys(key: &str) -> Result<Vec<String>, String> {
    match hklm().open_subkey_with_flags(key, KEY_READ | KEY_WOW64_64KEY) {
        Err(e) if not_found(&e) => Ok(Vec::new()),
        Err(e) => Err(e.to_string()),
        Ok(k) => k.enum_keys().collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string()),
    }
}

fn valid_subkey(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains('\\')
}

fn valid_guid(id: &str) -> bool {
    id.len() == 36 && id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
}

/// Whether a rule's action already gives what `want` asks: Block (1) only by
/// Block; Audit (2) by Audit or anything stricter, so a rule never goes down.
fn asr_meets(want: u32, action: u32) -> bool {
    match want {
        1 => action == 1,
        _ => matches!(action, 1 | 2 | 6),
    }
}

/// The wanted rules below the wanted action, each with its current action.
fn asr_unmet(wanted: &[&str], want: u32, ids: &[String], actions: &[u32]) -> Vec<(String, Option<u32>)> {
    wanted
        .iter()
        .filter_map(|guid| {
            let now = ids.iter().position(|i| i.trim().eq_ignore_ascii_case(guid)).and_then(|i| actions.get(i).copied());
            (!now.is_some_and(|a| asr_meets(want, a))).then(|| ((*guid).to_owned(), now))
        })
        .collect()
}

fn asr_read() -> Result<AsrRead, String> {
    let out = ps(ASR_READ, &[])?;
    serde_json::from_str(&out).map_err(|_| format!("unexpected output reading the ASR rules: {out:.200}"))
}

fn asr_add(pairs: &[(String, String)]) -> Result<(), String> {
    if pairs.is_empty() {
        return Ok(());
    }
    let ids = pairs.iter().map(|(i, _)| i.as_str()).collect::<Vec<_>>().join(",");
    let actions = pairs.iter().map(|(_, a)| a.as_str()).collect::<Vec<_>>().join(",");
    ps(ASR_ADD, &[("KQ_IDS", &ids), ("KQ_ACTIONS", &actions)]).map(drop)
}

/// A value's place in `UserRegistryValues`, for the journal.
fn value_id(key: &str, name: &str) -> String {
    format!("{key}|{name}")
}

pub(super) fn read(s: &Setting, item: Option<&str>) -> Result<Prior, String> {
    let prior = |stored, text| Ok(Prior { setting_id: s.id.into(), stored, live: None, item: item.map(str::to_owned), text });
    match s.target {
        Target::RegistryEachSubkey { key, name } => {
            let mut lines = Vec::new();
            for sub in subkeys(key)? {
                let now = read_dword(&hklm(), &format!(r"{key}\{sub}"), name)?;
                if now != Some(s.value) {
                    lines.push(saved_line(&sub, now));
                }
            }
            prior(Some(lines.len() as u32), joined(lines))
        }
        Target::RegistryIfPresent { key, name } => prior(read_dword(&hklm(), key, name)?, None),
        Target::RegistryDeleteItem { key } => prior(None, read_raw(&hklm(), key, need(item, s)?)?.map(|v| encode_raw(&v))),
        Target::UserRegistryDelete { key, name } => prior(None, read_raw(&user_hive(need(item, s)?)?, key, name)?.map(|v| encode_raw(&v))),
        Target::UserRegistryValues { values } => {
            let hive = user_hive(need(item, s)?)?;
            let mut lines = Vec::new();
            for (key, name, want) in values {
                let now = read_dword(&hive, key, name)?;
                if now != Some(*want) {
                    lines.push(saved_line(&value_id(key, name), now));
                }
            }
            prior(Some(lines.len() as u32), joined(lines))
        }
        Target::MpAsrRules { ids } => {
            let now = asr_read()?;
            let lines: Vec<String> = asr_unmet(ids, s.value, &now.ids, &now.actions).iter().map(|(id, a)| saved_line(id, *a)).collect();
            prior(Some(lines.len() as u32), joined(lines))
        }
        Target::WifiProfileRemove => ps_read(s, item, WIFI_EXPORT, &[("KQ_ITEM", need(item, s)?)]),
        Target::AccountPasswordRequired => ps_read(s, item, ACCOUNT_PASSWORD_READ, &[("KQ_ITEM", need(item, s)?)]),
        _ => Err("not one of these kinds".into()),
    }
}

pub(super) fn write(s: &Setting, to: &Prior) -> Result<(), String> {
    let item = to.item.as_deref();
    match s.target {
        Target::RegistryEachSubkey { key, name } => match &to.text {
            Some(saved) => {
                for line in saved.lines() {
                    let (sub, v) = parse_line(line)?;
                    if !valid_subkey(sub) {
                        return Err("malformed journalled value".into());
                    }
                    write_dword(&hklm(), &format!(r"{key}\{sub}"), name, v)?;
                }
                Ok(())
            }
            None if to.stored == Some(0) => {
                for sub in subkeys(key)? {
                    let path = format!(r"{key}\{sub}");
                    if read_dword(&hklm(), &path, name)? != Some(s.value) {
                        write_dword(&hklm(), &path, name, Some(s.value))?;
                    }
                }
                Ok(())
            }
            None => Ok(()),
        },
        Target::RegistryIfPresent { key, name } => write_dword(&hklm(), key, name, to.stored),
        Target::RegistryDeleteItem { key } => {
            let value = need(item, s)?;
            match &to.text {
                Some(raw) => write_raw(&hklm(), key, value, &decode_raw(raw)?),
                None => delete_value(&hklm(), key, value),
            }
        }
        Target::UserRegistryDelete { key, name } => {
            let hive = user_hive(need(item, s)?)?;
            match &to.text {
                Some(raw) => write_raw(&hive, key, name, &decode_raw(raw)?),
                None => delete_value(&hive, key, name),
            }
        }
        Target::UserRegistryValues { values } => {
            let hive = user_hive(need(item, s)?)?;
            match &to.text {
                Some(saved) => {
                    for line in saved.lines() {
                        let (id, v) = parse_line(line)?;
                        let (key, name, _) = values
                            .iter()
                            .find(|(k, n, _)| value_id(k, n) == id)
                            .ok_or("the journal names a value this fix does not write")?;
                        write_dword(&hive, key, name, v)?;
                    }
                    Ok(())
                }
                None if to.stored == Some(0) => {
                    for (key, name, want) in values {
                        if read_dword(&hive, key, name)? != Some(*want) {
                            write_dword(&hive, key, name, Some(*want))?;
                        }
                    }
                    Ok(())
                }
                None => Ok(()),
            }
        }
        Target::MpAsrRules { ids } => match &to.text {
            Some(saved) => {
                let (mut add, mut remove) = (Vec::new(), Vec::new());
                for line in saved.lines() {
                    let (id, v) = parse_line(line)?;
                    if !valid_guid(id) {
                        return Err("malformed journalled value".into());
                    }
                    match v {
                        Some(code) => add.push((id.to_owned(), khandaq_core::expert::profiles::asr_action_name(code).to_owned())),
                        None => remove.push(id),
                    }
                }
                asr_add(&add)?;
                if !remove.is_empty() {
                    ps(ASR_REMOVE, &[("KQ_IDS", &remove.join(","))])?;
                }
                Ok(())
            }
            None if to.stored == Some(0) => {
                let now = asr_read()?;
                let action = khandaq_core::expert::profiles::asr_action_name(s.value);
                let pairs: Vec<(String, String)> =
                    asr_unmet(ids, s.value, &now.ids, &now.actions).into_iter().map(|(id, _)| (id, action.to_owned())).collect();
                asr_add(&pairs)
            }
            None => Ok(()),
        },
        Target::WifiProfileRemove => {
            let name = need(item, s)?;
            match &to.text {
                Some(xml) => ps(WIFI_ADD, &[("KQ_TEXT", xml)]).map(drop),
                None => ps(WIFI_DELETE, &[("KQ_ITEM", name)]).map(drop),
            }
        }
        Target::AccountPasswordRequired => {
            let Some(v) = to.stored else { return Ok(()) };
            let flag = if v == 0 { "/passwordreq:no" } else { "/passwordreq:yes" };
            run(&system32("net.exe"), &["user", need(item, s)?, flag], None, &[]).map(drop)
        }
        _ => Err("not one of these kinds".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn journal_lines_round_trip() {
        assert_eq!(parse_line(&saved_line("Tcpip_{A}", Some(0))).unwrap(), ("Tcpip_{A}", Some(0)));
        assert_eq!(parse_line(&saved_line("Tcpip_{A}", None)).unwrap(), ("Tcpip_{A}", None));
        let id = value_id(r"Software\Policies\Microsoft\Office\16.0\word\Security", "vbawarnings");
        assert_eq!(parse_line(&saved_line(&id, Some(1))).unwrap(), (id.as_str(), Some(1)));
        assert!(parse_line("no equals").is_err());
        assert!(parse_line("=1").is_err());
        assert!(parse_line("x=y").is_err());
    }

    #[test]
    fn journalled_subkeys_cannot_leave_the_key() {
        assert!(valid_subkey("Tcpip_{0D1A}"));
        assert!(!valid_subkey(r"..\..\Run"));
        assert!(!valid_subkey(".."));
        assert!(!valid_subkey(""));
    }

    const A: &str = "d4f940ab-401b-4efc-aadc-ad5f3c50688a";
    const B: &str = "3b576869-a4ec-4529-8536-b80a7769e899";

    #[test]
    fn audit_never_lowers_a_rule_and_block_needs_block() {
        let ids = vec![A.to_ascii_uppercase(), B.to_owned()];
        // A blocks already: Audit leaves it alone, B (off) needs changing.
        assert_eq!(asr_unmet(&[A, B], 2, &ids, &[1, 0]), vec![(B.to_owned(), Some(0))]);
        // Warn counts as at least Audit.
        assert!(asr_unmet(&[A], 2, std::slice::from_ref(&ids[0]), &[6]).is_empty());
        // Block wants Block: audit and warn rules still change.
        assert_eq!(asr_unmet(&[A, B], 1, &ids, &[2, 6]).len(), 2);
        assert!(asr_unmet(&[A, B], 1, &ids, &[1, 1]).is_empty());
        // Not configured is journalled as "not set", so undo removes the rule.
        assert_eq!(asr_unmet(&[A], 2, &[], &[]), vec![(A.to_owned(), None)]);
        assert!(valid_guid(A) && !valid_guid("x,y"));
    }

    /// Reads the machine-wide new kinds only, writing nothing. Run by hand.
    #[test]
    #[ignore = "reads the live system"]
    fn live_read_netbios() {
        let s = khandaq_core::expert::profiles::setting("win.netbios_off").unwrap();
        println!("{:?}", read(s, None));
    }
}
