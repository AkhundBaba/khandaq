//! `os.health.startup`: how long start-up took and which start-up items
//! deserve a look.
//!
//! Measured, never guessed: Windows' own boot performance events
//! (`Microsoft-Windows-Diagnostics-Performance/Operational`: 100 boot,
//! 101 a program, 103 a service that slowed boot), `systemd-analyze time` and
//! `blame` on Linux. macOS records no per-boot timing, so there only the
//! launchd jobs are looked at, and the summary says boot time is not measured.
//!
//! An item is reported when it delayed boot past the data threshold, runs a
//! program that is missing, or its program is not signed (Windows, macOS) or
//! comes from no package (Linux). Each carries the one-item
//! `os.persistence.disable` fix, unless it belongs to the operating system,
//! a security product or Al-Khandaq: those are named, never offered.

use khandaq_core::{CheckMeta, Finding, Severity};

use super::{Protected, StartupRules, secs};
use crate::startup_items::{Kind, fix_for};
use crate::util::with_severity;

/// Who made what an item runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Maker {
    /// The operating system's own (Microsoft-signed, Apple's, a core unit).
    Os,
    /// Signed by, or (Linux) packaged by, this vendor.
    Vendor(String),
    Unsigned,
    /// The program it runs is not there.
    Missing,
    /// Not checked (a shortcut) or not from any package.
    Unknown,
}

impl Maker {
    fn vendor(&self) -> Option<&str> {
        match self {
            Maker::Vendor(v) => Some(v),
            _ => None,
        }
    }

    fn label(&self) -> String {
        match self {
            Maker::Os => "operating system".into(),
            Maker::Vendor(v) => v.clone(),
            Maker::Unsigned => "unsigned".into(),
            Maker::Missing => "program missing".into(),
            Maker::Unknown => "unknown".into(),
        }
    }
}

/// A batch file, which cannot be signed.
#[cfg_attr(not(windows), allow(dead_code))] // reached from the Windows probe and tests only
pub fn is_batch(file: &str) -> bool {
    let f = file.to_ascii_lowercase();
    f.ends_with(".bat") || f.ends_with(".cmd")
}

/// One thing that starts by itself.
#[derive(Debug, Clone)]
pub struct Item {
    pub kind: Kind,
    /// The id `os.persistence.disable` takes for this kind.
    pub id: String,
    pub name: String,
    pub command: String,
    pub maker: Maker,
    /// Starts by its own setting (a static systemd unit does not, so it cannot be turned off alone).
    pub enabled: bool,
    /// How much it delayed boot, as measured.
    pub slow_ms: Option<u64>,
}

/// Boot durations in milliseconds, newest first, or why there are none.
#[derive(Debug, Clone)]
pub enum Boot {
    Measured(Vec<u64>),
    /// Why not, as evidence text.
    Unmeasured(&'static str),
}

/// The middle of the newest `n` durations.
pub fn median(boots: &[u64], n: usize) -> Option<u64> {
    let mut v: Vec<u64> = boots.iter().take(n.max(1)).copied().collect();
    if v.is_empty() {
        return None;
    }
    v.sort_unstable();
    let m = v.len() / 2;
    Some(if v.len().is_multiple_of(2) { (v[m - 1] + v[m]) / 2 } else { v[m] })
}

/// Why an item is reported, most important first.
fn reason(item: &Item, rules: &StartupRules) -> Option<&'static str> {
    let limit = if item.kind == Kind::SystemdUnit { rules.unit_slow_ms } else { rules.item_slow_ms };
    match (&item.maker, item.slow_ms) {
        (Maker::Missing, _) => Some("missing"),
        (_, Some(ms)) if ms >= limit => Some("slow"),
        (Maker::Unsigned, _) => Some("unsigned"),
        // A unit no package installed is worth naming; a shortcut or COM handler is simply not checked.
        (Maker::Unknown, _) if item.kind == Kind::SystemdUnit => Some("unknown"),
        _ => None,
    }
}

/// Never offered: the operating system's, a security product's, Al-Khandaq's.
fn protected(item: &Item, p: &Protected) -> bool {
    item.maker == Maker::Os || p.security(item.maker.vendor(), &item.command) || p.own(&item.command) || p.own(&item.name)
}

/// `items` are the ones looked at closely; `total` counts every item that starts by itself.
pub fn evaluate(meta: &CheckMeta, items: &[Item], total: usize, boot: &Boot, rules: &StartupRules, p: &Protected) -> Vec<Finding> {
    let count = total.to_string();
    let mut out = vec![match boot {
        Boot::Measured(boots) if !boots.is_empty() => {
            let m = median(boots, rules.boots_considered).unwrap_or_default();
            let used = boots.len().min(rules.boots_considered.max(1)).to_string();
            let s = secs(m);
            let f = if m >= rules.boot_warn_secs * 1000 {
                with_severity(
                    meta.warn(format!("Start-up is slow: {s} s (middle of the last {used} boots)"))
                        .key("sum.os.health.startup.slow_boot", &[("secs", &s), ("boots", &used)]),
                    Severity::Low,
                )
            } else {
                with_severity(
                    meta.pass(format!("Start-up takes {s} s (middle of the last {used} boots); items that start by themselves: {count}"))
                        .key("sum.os.health.startup.ok", &[("secs", &s), ("boots", &used), ("items", &count)]),
                    Severity::Info,
                )
            };
            let list: Vec<String> = boots.iter().take(rules.boots_considered.max(1)).map(|ms| secs(*ms)).collect();
            f.evidence("boot_seconds", list.join(", ")).evidence("items", &count)
        }
        Boot::Measured(_) | Boot::Unmeasured(_) => {
            let why = match boot {
                Boot::Unmeasured(why) => why,
                _ => "the operating system has recorded no boot yet",
            };
            with_severity(
                meta.pass(format!("Items that start by themselves: {count} (boot time is not measured here)"))
                    .key("sum.os.health.startup.unmeasured", &[("items", &count)]),
                Severity::Info,
            )
            .evidence("boot_time", why)
            .evidence("items", &count)
        }
    }];

    let mut flagged: Vec<(&Item, &'static str)> = items.iter().filter_map(|i| reason(i, rules).map(|r| (i, r))).collect();
    flagged.sort_by_key(|(i, r)| (*r != "missing", std::cmp::Reverse(i.slow_ms.unwrap_or(0))));
    for (item, why) in flagged.into_iter().take(30) {
        let name = item.name.as_str();
        let s = secs(item.slow_ms.unwrap_or(0));
        let f = if protected(item, p) {
            if why != "slow" {
                continue;
            }
            with_severity(
                meta.pass(format!("{name} (part of the operating system or security software) delayed start-up by {s} s"))
                    .key("sum.os.health.startup.slow_protected", &[("name", name), ("secs", &s)]),
                Severity::Info,
            )
        } else {
            let f = match why {
                "missing" => meta
                    .warn(format!("{name} starts by itself but the program it runs is missing"))
                    .key("sum.os.health.startup.missing", &[("name", name)]),
                "slow" => meta
                    .warn(format!("{name} delayed start-up by {s} s"))
                    .key("sum.os.health.startup.slow", &[("name", name), ("secs", &s)]),
                "unknown" => meta
                    .warn(format!("{name} starts by itself and does not come from any installed package"))
                    .key("sum.os.health.startup.unknown", &[("name", name)]),
                _ => meta
                    .warn(format!("{name} starts by itself and its program is not signed"))
                    .key("sum.os.health.startup.unsigned", &[("name", name)]),
            };
            let f = with_severity(f, Severity::Low);
            // One item, after a plan and approval; static units cannot be turned off on their own.
            if item.enabled {
                f.fix(fix_for(item.kind, &item.id))
            } else {
                f.evidence("not_offered", "it starts only because another unit needs it")
            }
        };
        let f = f.evidence("subject", &item.id).evidence("kind", item.kind.as_str()).evidence("command", &item.command);
        let f = f.evidence("maker", item.maker.label());
        out.push(match item.slow_ms {
            Some(ms) => f.evidence("delay_ms", ms),
            None => f,
        });
    }
    out
}

/// One boot delay from the events: name, friendly name (both lowercase), milliseconds.
pub type Delay = (String, String, u64);

/// The longest boot delay recorded for an item; `keys` are its file name, service name or display name.
pub fn slow_for(slow: &[Delay], keys: &[&str]) -> Option<u64> {
    slow.iter().filter(|(n, f, _)| keys.iter().any(|k| !k.is_empty() && (n == k || f == k))).map(|(_, _, ms)| *ms).max()
}

// ---------------------------------------------------------------- parsers

/// `<Data Name='BootTime'>12345</Data>` (either quote) from a rendered event.
pub fn event_data<'a>(xml: &'a str, name: &str) -> Option<&'a str> {
    [format!("Name='{name}'>"), format!("Name=\"{name}\">")].iter().find_map(|tag| {
        let rest = &xml[xml.find(tag.as_str())? + tag.len()..];
        Some(rest[..rest.find("</Data>")?].trim())
    })
}

/// A systemd duration (`1min 2.345s`, `812ms`, `1h 3min`) in milliseconds.
pub fn systemd_ms(text: &str) -> Option<u64> {
    let mut total = 0f64;
    let mut any = false;
    for word in text.split_whitespace() {
        let (num, unit) = word.split_at(word.find(|c: char| c.is_ascii_alphabetic() || c == 'µ')?);
        let n: f64 = num.parse().ok()?;
        total += n * match unit {
            "ms" => 1.0,
            "us" | "µs" => 0.001,
            "min" => 60_000.0,
            "h" => 3_600_000.0,
            "s" => 1000.0,
            _ => return None,
        };
        any = true;
    }
    any.then_some(total.round() as u64)
}

/// The total of `systemd-analyze time`: `Startup finished in ... = 25.1s`.
pub fn systemd_total(text: &str) -> Option<u64> {
    let line = text.lines().find(|l| l.contains("Startup finished in"))?;
    systemd_ms(line.rsplit('=').next()?.trim())
}

/// `systemd-analyze blame`: `(unit, milliseconds)` per line.
pub fn systemd_blame(text: &str) -> Vec<(String, u64)> {
    text.lines()
        .filter_map(|l| {
            let l = l.trim();
            let (time, unit) = l.rsplit_once(char::is_whitespace)?;
            Some((unit.to_string(), systemd_ms(time.trim())?))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use khandaq_core::Status;

    use super::*;
    use crate::runtime::rules;

    fn meta() -> CheckMeta {
        crate::runtime::checks().into_iter().find(|c| c.meta().id == crate::runtime::STARTUP_ID).unwrap().meta().clone()
    }

    fn item(name: &str, maker: Maker, slow: Option<u64>) -> Item {
        Item {
            kind: Kind::ScheduledTask,
            id: format!(r"\Vendor\{name}"),
            name: name.into(),
            command: format!(r"C:\Program Files\Vendor\{name}.exe"),
            maker,
            enabled: true,
            slow_ms: slow,
        }
    }

    fn key(f: &Finding) -> &str {
        f.summary_key.as_ref().unwrap().key.as_str()
    }

    #[test]
    fn batch_files() {
        assert!(is_batch(r"C:\Program Files\App\Check.BAT") && is_batch("run.cmd"));
        assert!(!is_batch(r"C:\x.bat\app.exe"));
    }

    #[test]
    fn boot_time_is_the_middle_of_the_last_boots() {
        assert_eq!(median(&[30_000, 200_000, 40_000, 50_000, 35_000, 999_999], 5), Some(40_000));
        assert_eq!(median(&[10, 20], 5), Some(15));
        assert_eq!(median(&[], 5), None);
        let r = &rules().startup;
        let fast = evaluate(&meta(), &[], 0, &Boot::Measured(vec![30_000, 32_000]), r, &rules().protected);
        assert_eq!((fast[0].status, key(&fast[0])), (Status::Pass, "sum.os.health.startup.ok"));
        // One slow boot among fast ones does not make start-up slow; most of them slow does.
        let one_bad = evaluate(&meta(), &[], 0, &Boot::Measured(vec![300_000, 30_000, 31_000]), r, &rules().protected);
        assert_eq!(one_bad[0].status, Status::Pass);
        let slow = evaluate(&meta(), &[], 0, &Boot::Measured(vec![120_000, 130_000, 30_000]), r, &rules().protected);
        assert_eq!((slow[0].status, key(&slow[0])), (Status::Warn, "sum.os.health.startup.slow_boot"));
        let none = evaluate(&meta(), &[], 0, &Boot::Unmeasured("macOS records no boot timing"), r, &rules().protected);
        assert_eq!((none[0].status, key(&none[0])), (Status::Pass, "sum.os.health.startup.unmeasured"));
        assert_eq!(none[0].evidence["boot_time"], "macOS records no boot timing");
    }

    #[test]
    fn slow_missing_and_unsigned_items_are_flagged_with_the_one_item_fix() {
        let r = &rules().startup;
        let items = [
            item("Updater", Maker::Vendor("Vendor Ltd".into()), Some(r.item_slow_ms + 1)),
            item("Fast", Maker::Vendor("Vendor Ltd".into()), Some(r.item_slow_ms - 1)),
            item("Gone", Maker::Missing, None),
            item("Helper", Maker::Unsigned, None),
            item("Quiet", Maker::Vendor("Vendor Ltd".into()), None),
            // A COM handler or shortcut: not checked, so not reported.
            item("ComHandler", Maker::Unknown, None),
        ];
        let f = evaluate(&meta(), &items, items.len(), &Boot::Measured(vec![40_000]), r, &rules().protected);
        let keys: Vec<&str> = f.iter().skip(1).map(key).collect();
        assert_eq!(keys, ["sum.os.health.startup.missing", "sum.os.health.startup.slow", "sum.os.health.startup.unsigned"]);
        for x in &f[1..] {
            assert_eq!(x.status, Status::Warn);
            let fix = x.fix.as_ref().expect("offered");
            assert_eq!((fix.action_id.as_str(), fix.args["kind"].as_str()), ("os.persistence.disable", "scheduled_task"));
            assert_eq!(fix.args["id"], x.evidence["subject"]);
        }
        assert_eq!(f[0].evidence["items"], "6");
    }

    #[test]
    fn system_security_and_own_items_are_never_offered() {
        let r = &rules().startup;
        let slow = Some(r.item_slow_ms * 2);
        let mut own = item("Tray", Maker::Vendor("Vendor Ltd".into()), slow);
        own.command = r"C:\Program Files\Al-Khandaq\khandaq-tray.exe".into();
        let items = [
            item("Defrag", Maker::Os, slow),
            item("Sensor", Maker::Vendor("CrowdStrike, Inc.".into()), slow),
            own,
            item("OsUnsigned", Maker::Os, None),
        ];
        let f = evaluate(&meta(), &items, items.len(), &Boot::Measured(vec![40_000]), r, &rules().protected);
        assert_eq!(f.len(), 4, "three slow protected items are named; nothing else");
        for x in &f[1..] {
            assert_eq!((x.status, key(x), x.fix.is_none()), (Status::Pass, "sum.os.health.startup.slow_protected", true));
        }
    }

    #[test]
    fn units_use_their_own_threshold_and_static_units_are_not_offered() {
        let r = &rules().startup;
        let unit = |name: &str, ms: u64, enabled: bool| Item {
            kind: Kind::SystemdUnit,
            id: format!("{name}.service"),
            name: format!("{name}.service"),
            command: String::new(),
            maker: Maker::Vendor("the package x".into()),
            enabled,
            slow_ms: Some(ms),
        };
        let mut local = unit("local", r.unit_slow_ms - 1, true);
        local.maker = Maker::Unknown;
        let items =
            [unit("quick", r.item_slow_ms, true), unit("slowpoke", r.unit_slow_ms, true), unit("dep", r.unit_slow_ms, false), local];
        let f = evaluate(&meta(), &items, 120, &Boot::Measured(vec![20_000]), r, &rules().protected);
        assert_eq!(f.len(), 4);
        assert!(f[1].fix.is_some() && f[2].fix.is_none() && f[2].evidence.contains_key("not_offered"));
        assert_eq!(key(&f[3]), "sum.os.health.startup.unknown", "a unit from no package is named");
        assert_eq!(f[0].evidence["items"], "120", "every unit is counted, not only the ones looked at");
    }

    #[test]
    fn boot_delays_are_matched_by_name_and_the_longest_wins() {
        let slow = vec![
            ("onedrive.exe".to_string(), "microsoft onedrive".to_string(), 4000),
            ("onedrive.exe".to_string(), "microsoft onedrive".to_string(), 9000),
            ("vendorsvc".to_string(), "vendor update service".to_string(), 7000),
        ];
        assert_eq!(slow_for(&slow, &["onedrive.exe"]), Some(9000));
        assert_eq!(slow_for(&slow, &["x", "vendor update service"]), Some(7000));
        assert_eq!(slow_for(&slow, &["", "other.exe"]), None);
    }

    #[test]
    fn event_and_systemd_text() {
        let xml = "<Event><EventData><Data Name='BootTime'>41234</Data><Data Name=\"Name\">OneDrive.exe</Data></EventData></Event>";
        assert_eq!(event_data(xml, "BootTime"), Some("41234"));
        assert_eq!(event_data(xml, "Name"), Some("OneDrive.exe"));
        assert_eq!(event_data(xml, "Missing"), None);

        assert_eq!(systemd_ms("1min 2.345s"), Some(62_345));
        assert_eq!(systemd_ms("812ms"), Some(812));
        assert_eq!(systemd_ms("1h 3min"), Some(3_780_000));
        assert_eq!(systemd_ms("fast"), None);
        let time = "Startup finished in 4.012s (firmware) + 2.003s (loader) + 1.500s (kernel) + 17.585s (userspace) = 25.100s\n\
                    graphical.target reached after 17.4s in userspace.";
        assert_eq!(systemd_total(time), Some(25_100));
        assert_eq!(systemd_total("Bootup is not yet finished."), None);
        let blame = "  1min 2.100s plymouth-quit-wait.service\n     812ms snapd.service\n garbage\n";
        assert_eq!(systemd_blame(blame), [("plymouth-quit-wait.service".to_string(), 62_100), ("snapd.service".to_string(), 812)]);
    }
}
