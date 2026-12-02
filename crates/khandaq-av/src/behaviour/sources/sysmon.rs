//! Sysmon as an event source (Windows), when it is installed: the built-in
//! "Sysmon" optional feature of current Windows 11 / Server, or the
//! Sysinternals download. Sysmon sees what ETW alone does not give us
//! cleanly: full command lines of short-lived processes, `OriginalFileName`,
//! process access (credential dumping), file deletes.
//!
//! Reads `Microsoft-Windows-Sysmon/Operational` with `EvtSubscribe` (future
//! events only), renders each event as XML and maps its `EventData` fields,
//! which already use Sigma's names, onto [`Event`]s.

use std::time::Duration;

use khandaq_core::StopToken;
use windows::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
use windows::Win32::System::EventLog::{
    EVT_HANDLE, EvtClose, EvtNext, EvtRender, EvtRenderEventXml, EvtSubscribe, EvtSubscribeToFutureEvents,
};
use windows::Win32::System::Threading::{CreateEventW, WaitForSingleObject};
use windows::core::PCWSTR;

use super::Emitter;
use crate::behaviour::event::{Category, Event, Source};

pub const CHANNEL: &str = "Microsoft-Windows-Sysmon/Operational";

/// The recommended configuration Al-Khandaq ships (own work; for a fuller
/// configuration see the MIT-licensed sysmon-modular project).
/// Stored scrambled ([`crate::hidden`]); read it through [`recommended_config`].
const RECOMMENDED_CONFIG: &[u8] = crate::hidden!("../../../rules/sysmon/khandaq-sysmon.xml");

/// The Sysmon configuration Al-Khandaq recommends.
pub fn recommended_config() -> String {
    crate::hidden::reveal(RECOMMENDED_CONFIG)
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

/// `av.sysmon.enable`: installs Sysmon with the recommended configuration.
/// Uses the built-in Windows "Sysmon" optional feature (Windows 11 24H2 and
/// later, Server 2025) when `sysmon.exe` is not there yet; on older Windows
/// the plan says to install Sysinternals Sysmon first. Undo: `sysmon -u`.
pub struct EnableSysmon {
    meta: khandaq_core::ActionMeta,
}

impl EnableSysmon {
    pub fn new() -> Self {
        Self {
            meta: khandaq_core::ActionMeta {
                id: "av.sysmon.enable",
                title: "Turn on Sysmon for behaviour protection",
                domain: khandaq_core::Domain::Software,
                targets: khandaq_core::Targets::WINDOWS,
                description: "Turns on the built-in Windows Sysmon feature if needed and installs it with Al-Khandaq's recommended configuration, so behaviour protection sees full command lines, process access and file deletes.",
                requires_admin: true,
                reversible: false,
            },
        }
    }
}

impl Default for EnableSysmon {
    fn default() -> Self {
        Self::new()
    }
}

fn system32() -> std::path::PathBuf {
    std::path::PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into())).join("System32")
}

/// The commands the action runs, in order.
pub fn enable_steps(sysmon_present: bool, config: &std::path::Path) -> Vec<(std::path::PathBuf, Vec<String>)> {
    let sys = system32();
    let mut steps = Vec::new();
    if !sysmon_present {
        steps.push((
            sys.join("dism.exe"),
            vec!["/online".into(), "/enable-feature".into(), "/featurename:Sysmon".into(), "/norestart".into(), "/quiet".into()],
        ));
    }
    steps.push((sys.join("sysmon.exe"), vec!["-accepteula".into(), "-i".into(), config.display().to_string()]));
    steps
}

impl khandaq_core::Action for EnableSysmon {
    fn meta(&self) -> &khandaq_core::ActionMeta {
        &self.meta
    }

    fn plan(
        &self,
        _ctx: &khandaq_core::CheckContext,
        args: &std::collections::BTreeMap<String, String>,
    ) -> Result<khandaq_core::ActionPlan, khandaq_core::CheckError> {
        let config = crate::config::data_dir().join("khandaq-sysmon.xml");
        let present = system32().join("sysmon.exe").is_file();
        let mut warnings = Vec::new();
        if installed() {
            warnings.push("Sysmon is already installed; its configuration will be replaced with Al-Khandaq's.".into());
        }
        if !present {
            warnings.push("If this Windows has no built-in Sysmon feature, install Sysinternals Sysmon first and run this again.".into());
        }
        Ok(khandaq_core::ActionPlan {
            action_id: self.meta.id.into(),
            args: args.clone(),
            summary: "Install Sysmon with the recommended configuration".into(),
            items: enable_steps(present, &config)
                .into_iter()
                .map(|(p, a)| khandaq_core::PlanItem {
                    name: format!("{} {}", p.display(), a.join(" ")),
                    from: None,
                    to: Some("run".into()),
                })
                .collect(),
            reboot_may_be_required: !present,
            warnings,
            planned_at: khandaq_time::UtcTimestamp::now(),
        })
    }

    fn apply(
        &self,
        _ctx: &khandaq_core::CheckContext,
        _plan: &khandaq_core::ActionPlan,
        approved_by: &str,
        _progress: &dyn Fn(khandaq_core::Progress),
        _cancelled: &dyn Fn() -> bool,
    ) -> Result<khandaq_core::ActionOutcome, khandaq_core::CheckError> {
        let started = khandaq_time::UtcTimestamp::now();
        let config = crate::config::data_dir().join("khandaq-sysmon.xml");
        let mut items = Vec::new();
        let wrote = std::fs::create_dir_all(crate::config::data_dir()).and_then(|()| std::fs::write(&config, recommended_config()));
        items.push(khandaq_core::ItemOutcome {
            name: config.display().to_string(),
            succeeded: wrote.is_ok(),
            detail: wrote.err().map(|e| e.to_string()),
        });
        if items[0].succeeded {
            for (exe, args) in enable_steps(system32().join("sysmon.exe").is_file(), &config) {
                let out = std::process::Command::new(&exe).args(&args).stdin(std::process::Stdio::null()).output();
                let (ok, detail) = match out {
                    Ok(o) => (
                        o.status.success(),
                        String::from_utf8_lossy(&o.stdout).lines().last().unwrap_or_default().chars().take(200).collect::<String>(),
                    ),
                    Err(e) => (false, e.to_string()),
                };
                items.push(khandaq_core::ItemOutcome { name: exe.display().to_string(), succeeded: ok, detail: Some(detail) });
                if !ok {
                    break;
                }
            }
        }
        Ok(khandaq_core::ActionOutcome {
            action_id: self.meta.id.into(),
            status: khandaq_core::ActionOutcome::status_from(&items),
            started_at: started,
            finished_at: khandaq_time::UtcTimestamp::now(),
            items,
            reboot_required: false,
            approved_by: approved_by.into(),
        })
    }
}

/// Whether the Sysmon channel exists (Sysmon installed).
pub fn installed() -> bool {
    let key = format!(r"SYSTEM\CurrentControlSet\Services\EventLog\{CHANNEL}");
    winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE).open_subkey(&key).is_ok()
        || winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE)
            .open_subkey(format!(r"SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels\{CHANNEL}"))
            .is_ok()
}

/// The `EventData` fields of a rendered Sysmon event, and its event id.
pub fn parse_xml(xml: &str) -> Option<(u32, Vec<(String, String)>)> {
    let id_start = xml.find("<EventID")?;
    let after = &xml[id_start..];
    let gt = after.find('>')?;
    let end = after.find("</EventID>")?;
    let id: u32 = after[gt + 1..end].trim().parse().ok()?;
    let mut fields = Vec::new();
    let mut rest = xml;
    while let Some(i) = rest.find("<Data Name=") {
        rest = &rest[i + 11..];
        let q = rest.chars().next()?;
        let close = rest[1..].find(q)? + 1;
        let name = rest[1..close].to_string();
        let tail = &rest[close + 1..];
        let (value, next) = if let Some(t) = tail.strip_prefix("/>") {
            (String::new(), t)
        } else {
            let t = tail.strip_prefix('>')?;
            let e = t.find("</Data>")?;
            (unescape(&t[..e]), &t[e + 7..])
        };
        fields.push((name, value));
        rest = next;
    }
    Some((id, fields))
}

fn unescape(s: &str) -> String {
    s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&amp;", "&")
}

/// Maps a Sysmon event onto an engine event.
pub fn to_event(id: u32, fields: &[(String, String)]) -> Option<Event> {
    let get = |k: &str| fields.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
    let pid_of = |k: &str| get(k).and_then(|v| v.parse::<u32>().ok());
    let (category, pid) = match id {
        1 => (Category::ProcessCreation, pid_of("ProcessId")?),
        3 => (Category::NetworkConnection, pid_of("ProcessId")?),
        5 => (Category::ProcessTermination, pid_of("ProcessId")?),
        10 => (Category::ProcessAccess, pid_of("SourceProcessId")?),
        11 => (Category::FileEvent, pid_of("ProcessId")?),
        22 => (Category::DnsQuery, pid_of("ProcessId")?),
        23 | 26 => (Category::FileDelete, pid_of("ProcessId")?),
        _ => return None,
    };
    let mut e = Event::new(category, Source::Sysmon, pid);
    const KEEP: &[&str] = &[
        "Image",
        "CommandLine",
        "ParentImage",
        "ParentCommandLine",
        "ParentProcessId",
        "OriginalFileName",
        "User",
        "IntegrityLevel",
        "Hashes",
        "CurrentDirectory",
        "Product",
        "Company",
        "Description",
        "TargetFilename",
        "QueryName",
        "QueryResults",
        "DestinationIp",
        "DestinationPort",
        "DestinationHostname",
        "Initiated",
        "SourceImage",
        "TargetImage",
        "GrantedAccess",
        "CallTrace",
        "SourceProcessId",
        "TargetProcessId",
    ];
    for (k, v) in fields {
        if let Some(key) = KEEP.iter().find(|x| **x == k.as_str()) {
            e.set(key, v.clone());
        }
    }
    if id == 11 {
        e.set("EventType", "create");
    }
    // Sysmon 10 is about the source process; rules name it SourceImage.
    if id == 10
        && let Some(src) = get("SourceImage")
    {
        e.set("Image", src.to_string());
    }
    Some(e)
}

/// Subscribes to the channel and forwards events until `stop`.
pub fn start(em: Emitter, stop: &StopToken) -> Result<(), String> {
    let stop = stop.clone();
    // Subscribe on this thread first so failures are reported to the caller.
    // SAFETY: a fresh unnamed manual-reset event; closed by the reader thread.
    let signal = unsafe { CreateEventW(None, true, true, PCWSTR::null()) }.map_err(|e| e.to_string())?;
    let channel = wide(CHANNEL);
    let query = wide("*");
    // SAFETY: valid NUL-terminated strings and event handle.
    let sub = unsafe {
        EvtSubscribe(None, Some(signal), PCWSTR(channel.as_ptr()), PCWSTR(query.as_ptr()), None, None, None, EvtSubscribeToFutureEvents.0)
    }
    .map_err(|e| format!("cannot subscribe to {CHANNEL}: {e}"))?;
    let (sub_raw, signal_raw) = (sub.0 as usize, signal.0 as usize);
    std::thread::Builder::new()
        .name("behaviour sysmon".into())
        .spawn(move || {
            let sub = EVT_HANDLE(sub_raw as isize);
            let signal = windows::Win32::Foundation::HANDLE(signal_raw as *mut _);
            let mut buf: Vec<u16> = vec![0; 16 * 1024];
            'outer: while !stop.is_stopped() {
                // SAFETY: valid event handle.
                if unsafe { WaitForSingleObject(signal, 500) } != WAIT_OBJECT_0 {
                    continue;
                }
                loop {
                    let mut events = [0isize; 32];
                    let mut returned = 0u32;
                    // SAFETY: the array has room for 32 handles; each is closed below.
                    let ok = unsafe { EvtNext(sub, &mut events, 0, 0, &mut returned) }.is_ok();
                    if !ok || returned == 0 {
                        // SAFETY: valid event handle.
                        let _ = unsafe { windows::Win32::System::Threading::ResetEvent(signal) };
                        break;
                    }
                    for raw in &events[..returned as usize] {
                        let h = EVT_HANDLE(*raw);
                        let mut used = 0u32;
                        let mut count = 0u32;
                        // SAFETY: buffer of buf.len()*2 bytes; retried once with the size asked for.
                        let mut r = unsafe {
                            EvtRender(
                                None,
                                h,
                                EvtRenderEventXml.0,
                                (buf.len() * 2) as u32,
                                Some(buf.as_mut_ptr().cast()),
                                &mut used,
                                &mut count,
                            )
                        };
                        if r.is_err() && used as usize > buf.len() * 2 {
                            buf.resize(used as usize / 2 + 1, 0);
                            // SAFETY: as above with the larger buffer.
                            r = unsafe {
                                EvtRender(
                                    None,
                                    h,
                                    EvtRenderEventXml.0,
                                    (buf.len() * 2) as u32,
                                    Some(buf.as_mut_ptr().cast()),
                                    &mut used,
                                    &mut count,
                                )
                            };
                        }
                        if r.is_ok() {
                            let n = (used as usize / 2).saturating_sub(1).min(buf.len());
                            let xml = String::from_utf16_lossy(&buf[..n]);
                            if let Some((id, fields)) = parse_xml(&xml)
                                && let Some(e) = to_event(id, &fields)
                                && !em.send(e)
                            {
                                // SAFETY: closing handles we own.
                                unsafe {
                                    let _ = EvtClose(h);
                                }
                                break 'outer;
                            }
                        }
                        // SAFETY: each event handle from EvtNext is closed once.
                        unsafe {
                            let _ = EvtClose(h);
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            // SAFETY: closing the handles this thread owns.
            unsafe {
                let _ = EvtClose(sub);
                let _ = CloseHandle(signal);
            }
        })
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const XML: &str = r#"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Sysmon'/><EventID>1</EventID></System><EventData><Data Name='RuleName'>-</Data><Data Name='ProcessId'>4242</Data><Data Name='Image'>C:\Windows\System32\vssadmin.exe</Data><Data Name='OriginalFileName'>VSSADMIN.EXE</Data><Data Name='CommandLine'>vssadmin delete shadows /all /quiet &amp; echo &lt;x&gt;</Data><Data Name='ParentImage'>C:\Users\a\evil.exe</Data><Data Name='ParentProcessId'>4000</Data><Data Name='Empty'/></EventData></Event>"#;

    #[test]
    fn parses_and_maps_process_create() {
        let (id, fields) = parse_xml(XML).unwrap();
        assert_eq!(id, 1);
        assert!(fields.iter().any(|(k, v)| k == "Empty" && v.is_empty()));
        let e = to_event(id, &fields).unwrap();
        assert_eq!(e.pid, 4242);
        assert_eq!(e.category, Category::ProcessCreation);
        assert_eq!(e.get("CommandLine"), Some("vssadmin delete shadows /all /quiet & echo <x>"));
        assert_eq!(e.get("OriginalFileName"), Some("VSSADMIN.EXE"));
        assert_eq!(e.get("RuleName"), None, "only known fields kept");
        let set = crate::behaviour::ruleset::RuleSet::bundled("windows");
        assert!(set.matches(&e).any(|r| r.title.starts_with("Shadow Copies Deletion")));
    }

    #[test]
    fn enable_steps_use_the_feature_only_when_needed() {
        let cfg = std::path::Path::new(r"C:\ProgramData\Al-Khandaq\khandaq-sysmon.xml");
        let s = enable_steps(false, cfg);
        assert!(s[0].0.ends_with("dism.exe") && s[0].1.contains(&"/featurename:Sysmon".to_string()));
        assert!(s[1].0.ends_with("sysmon.exe") && s[1].1.contains(&"-accepteula".to_string()));
        assert_eq!(enable_steps(true, cfg).len(), 1);
    }

    #[test]
    fn recommended_config_is_xml_with_the_events_we_read() {
        assert!(recommended_config().contains("<Sysmon schemaversion="));
        for tag in ["ProcessCreate", "FileCreate", "NetworkConnect", "DnsQuery", "ProcessAccess", "FileDelete"] {
            assert!(recommended_config().contains(tag), "{tag}");
        }
    }
}
