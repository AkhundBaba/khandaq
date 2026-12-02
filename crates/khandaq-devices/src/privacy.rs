//! Camera, microphone and location use: the model shared by Windows (the
//! CapabilityAccessManager ConsentStore) and Ubuntu (`/dev/video*` holders,
//! PipeWire/PulseAudio capture streams), plus the pure decision logic.

use khandaq_core::{CheckMeta, Finding, FixRef, Severity, Status};
use khandaq_time::{CivilDateTime, TimeDelta, UtcTimestamp};

use crate::{SUBJECT, WithSeverity};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Capability {
    Camera,
    Microphone,
    Location,
}

impl Capability {
    pub const ALL: [Capability; 3] = [Capability::Camera, Capability::Microphone, Capability::Location];

    /// ConsentStore subkey name.
    pub fn store_name(self) -> &'static str {
        match self {
            Capability::Camera => "webcam",
            Capability::Microphone => "microphone",
            Capability::Location => "location",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Capability::Camera => "camera",
            Capability::Microphone => "microphone",
            Capability::Location => "location",
        }
    }

    pub fn check_id(self) -> &'static str {
        match self {
            Capability::Camera => "hw.privacy.camera",
            Capability::Microphone => "hw.privacy.microphone",
            Capability::Location => "hw.privacy.location",
        }
    }

    /// Accepts the label, the ConsentStore name and a few aliases.
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "camera" | "webcam" | "video" => Some(Capability::Camera),
            "microphone" | "mic" | "audio" => Some(Capability::Microphone),
            "location" | "gps" => Some(Capability::Location),
            _ => None,
        }
    }

    /// Whether unsigned or oddly-placed apps using it are worth a warning.
    fn is_sensitive(self) -> bool {
        matches!(self, Capability::Camera | Capability::Microphone)
    }
}

/// Authenticode state of the app's executable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signature {
    /// Valid embedded or catalog signature chaining to a trusted root.
    Signed,
    Unsigned,
    /// The executable no longer exists at the recorded path.
    Missing,
    /// Packaged (MSIX/Store) apps are signed by construction; Linux has no
    /// equivalent.
    NotChecked,
}

impl Signature {
    fn label(self) -> &'static str {
        match self {
            Signature::Signed => "signed",
            Signature::Unsigned => "unsigned",
            Signature::Missing => "file missing",
            Signature::NotChecked => "not checked",
        }
    }
}

/// Where an executable lives, as far as risk goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathLocation {
    /// A temp folder (`%TEMP%`, `C:\Windows\Temp`, `/tmp`, `/dev/shm`).
    Temp,
    /// Inside a Windows user profile's `AppData`, where per-user installers
    /// (Zoom, Discord, Slack) also live.
    AppData,
    Normal,
}

impl PathLocation {
    pub fn of(path: &str) -> Self {
        let p = path.replace('/', "\\").to_ascii_lowercase();
        let temp = ["\\appdata\\local\\temp\\", "\\windows\\temp\\", "\\temp\\", "\\tmp\\", "\\dev\\shm\\", "\\var\\tmp\\"];
        if temp.iter().any(|t| p.contains(t)) {
            PathLocation::Temp
        } else if p.contains("\\appdata\\") {
            PathLocation::AppData
        } else {
            PathLocation::Normal
        }
    }
}

/// One app's use of one capability.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppUsage {
    pub capability: Capability,
    /// Display name: package name or executable file name.
    pub app: String,
    /// ConsentStore subkey (package family name, or `C:#...#app.exe` under
    /// `NonPackaged`); what the block action targets. `None` on Linux.
    pub key: Option<String>,
    /// Full executable path, when known.
    pub path: Option<String>,
    /// MSIX/Store app (as opposed to a classic desktop app).
    pub packaged: bool,
    /// Account name, when read from another user's hive.
    pub user: Option<String>,
    /// SID of the hive this came from (Windows).
    pub user_sid: Option<String>,
    pub last_start: Option<UtcTimestamp>,
    pub last_stop: Option<UtcTimestamp>,
    pub in_use: bool,
    /// The per-app switch is set to Deny.
    pub denied: bool,
    /// Process holding the device (Linux).
    pub pid: Option<u32>,
    pub signature: Signature,
}

impl AppUsage {
    /// Identity used by the in-use monitor to diff snapshots.
    pub fn identity(&self) -> (Capability, String) {
        (self.capability, self.key.clone().or_else(|| self.path.clone()).unwrap_or_else(|| self.app.clone()))
    }

    /// Reasons this use is suspicious; empty when it is not.
    pub fn concerns(&self) -> Vec<&'static str> {
        if !self.capability.is_sensitive() {
            return Vec::new();
        }
        let location = self.path.as_deref().map(PathLocation::of).unwrap_or(PathLocation::Normal);
        let mut out = Vec::new();
        match self.signature {
            Signature::Unsigned => out.push("unsigned"),
            Signature::Missing if location != PathLocation::Normal => out.push("file deleted"),
            _ => {}
        }
        if location == PathLocation::Temp {
            out.push("runs from a temp folder");
        }
        if self.path.as_deref().is_some_and(|p| p.ends_with(" (deleted)")) {
            out.push("file deleted");
        }
        out.dedup();
        out
    }
}

/// Windows FILETIME (100 ns ticks since 1601-01-01 UTC); 0 means "never".
pub fn filetime_to_utc(ft: u64) -> Option<UtcTimestamp> {
    const TICKS_PER_SEC: u64 = 10_000_000;
    const EPOCH_DIFF_SECS: i64 = 11_644_473_600;
    if ft == 0 {
        return None;
    }
    let secs = (ft / TICKS_PER_SEC) as i64 - EPOCH_DIFF_SECS;
    let nanos = (ft % TICKS_PER_SEC) as u32 * 100;
    UtcTimestamp::from_timestamp(secs, nanos)
}

/// `NonPackaged` subkeys store paths with `#` for `\`: `C:#Program Files#x.exe`.
pub fn decode_nonpackaged(key: &str) -> String {
    key.replace('#', "\\")
}

/// Last path component of a Windows or Unix path.
pub fn file_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

/// `Microsoft.WindowsCamera_8wekyb3d8bbwe` → `Microsoft.WindowsCamera`.
pub fn package_display_name(family: &str) -> String {
    let name = family.rsplit_once('_').map_or(family, |(n, _)| n);
    match name {
        "MSTeams" | "MicrosoftTeams" => "Microsoft Teams".into(),
        "Microsoft.WindowsCamera" => "Windows Camera".into(),
        "Microsoft.WindowsSoundRecorder" => "Sound Recorder".into(),
        "Microsoft.WindowsMaps" => "Windows Maps".into(),
        "Microsoft.Windows.Photos" => "Photos".into(),
        other => other.to_string(),
    }
}

/// "In use now" means the app started and has not stopped.
pub fn in_use(start: Option<UtcTimestamp>, stop: Option<UtcTimestamp>) -> bool {
    start.is_some() && stop.is_none()
}

/// Use between 00:00 and 05:00 local time.
pub fn is_night(local: CivilDateTime) -> bool {
    local.hour() < 5
}

/// Per-app findings are kept for this long after the last use; in-use apps always.
pub const RECENT: TimeDelta = TimeDelta::days(30);
/// Suspicious uses (unsigned, temp folder, deleted file) are kept this long.
pub const RECENT_SUSPICIOUS: TimeDelta = TimeDelta::days(90);

/// "10:31" today, "28 Oct 15:30" otherwise (local time).
pub fn when(dt: UtcTimestamp, now: UtcTimestamp, to_local: fn(UtcTimestamp) -> CivilDateTime) -> String {
    let (l, n) = (to_local(dt), to_local(now));
    if l.date() == n.date() {
        l.strftime("%H:%M").to_string()
    } else if l.year() == n.year() {
        l.strftime("%-d %b %H:%M").to_string()
    } else {
        l.strftime("%-d %b %Y %H:%M").to_string()
    }
}

/// Findings for one capability: one per app, or a single `Pass`.
pub fn assess(
    meta: &CheckMeta,
    capability: Capability,
    usages: &[AppUsage],
    now: UtcTimestamp,
    to_local: fn(UtcTimestamp) -> CivilDateTime,
) -> Vec<Finding> {
    let mut mine: Vec<&AppUsage> = usages
        .iter()
        .filter(|u| u.capability == capability)
        .filter(|u| {
            let within = |d| u.last_start.is_some_and(|t| now - t <= d);
            u.in_use || within(RECENT) || (!u.concerns().is_empty() && within(RECENT_SUSPICIOUS))
        })
        .collect();
    // In use first, then most recent first.
    mine.sort_by(|a, b| b.in_use.cmp(&a.in_use).then(b.last_start.cmp(&a.last_start)).then(a.app.cmp(&b.app)));

    if mine.is_empty() {
        return vec![
            meta.pass(format!("No app used the {} in the last 30 days", capability.label()))
                .key("sum.hw.privacy.usage.none", &[("cap", capability.label())])
                .with_severity(Severity::Info),
        ];
    }
    mine.into_iter().map(|u| assess_one(meta, u, now, to_local)).collect()
}

fn assess_one(meta: &CheckMeta, u: &AppUsage, now: UtcTimestamp, to_local: fn(UtcTimestamp) -> CivilDateTime) -> Finding {
    let cap = u.capability.label();
    let concerns = u.concerns();
    let night = u.last_start.is_some_and(|t| is_night(to_local(t)));
    let name = if concerns.is_empty() { u.app.clone() } else { format!("{} ({})", u.app, concerns.join(", ")) };

    let base = match (u.in_use, u.last_start) {
        (true, Some(_)) => "using_since",
        (true, None) => "using",
        (false, Some(_)) => "used_at",
        (false, None) => "used",
    };
    let at = u.last_start.map(|t| when(t, now, to_local)).unwrap_or_default();
    let mut summary = match (u.in_use, u.last_start) {
        (true, Some(t)) => format!("{name} is using the {cap} now (since {})", when(t, now, to_local)),
        (true, None) => format!("{name} is using the {cap} now"),
        (false, Some(t)) => format!("{name} used the {cap} at {}", when(t, now, to_local)),
        (false, None) => format!("{name} has used the {cap}"),
    };
    if night && u.capability.is_sensitive() {
        summary.push_str(" — at night");
    }
    if u.denied {
        summary.push_str("; now blocked");
    }

    let (status, severity) = if concerns.is_empty() { (Status::Pass, Severity::Info) } else { (Status::Warn, Severity::Medium) };
    let key = format!(
        "sum.hw.privacy.usage.{base}{}{}",
        if night && u.capability.is_sensitive() { "_night" } else { "" },
        if u.denied { "_blocked" } else { "" }
    );
    let mut f = meta
        .finding(status, summary)
        .key(key, &[("name", &name), ("cap", cap), ("when", &at)])
        .with_severity(severity)
        .evidence(SUBJECT, &u.app)
        .evidence("capability", cap);
    if let Some(p) = &u.path {
        f = f.evidence("path", p);
    }
    if let Some(k) = &u.key {
        f = f.evidence("consent_key", k);
    }
    if let Some(user) = &u.user {
        f = f.evidence("user", user);
    }
    if let Some(sid) = &u.user_sid {
        f = f.evidence("user_sid", sid);
    }
    if let Some(t) = u.last_start {
        f = f.evidence("last_used_start", t.to_rfc3339());
    }
    if let Some(t) = u.last_stop {
        f = f.evidence("last_used_stop", t.to_rfc3339());
    }
    if let Some(pid) = u.pid {
        f = f.evidence("pid", pid);
    }
    f = f.evidence("in_use", u.in_use).evidence("packaged", u.packaged).evidence("signature", u.signature.label());
    if night {
        f = f.evidence("note", "Used between 00:00 and 05:00 local time");
    }
    if !concerns.is_empty() {
        f = f.remediation(format!("If you do not recognise {}, block its {cap} access and scan the file with antivirus.", u.app));
    }
    if let (false, Some(key)) = (u.denied, &u.key) {
        let mut fix = FixRef::new("hw.privacy.block_app").arg("capability", cap).arg("app", key);
        if let Some(sid) = &u.user_sid {
            fix = fix.arg("user_sid", sid);
        }
        f = f.fix(fix);
    }
    f
}

/// The device-wide, all-apps and desktop-apps switches for one capability,
/// as raw ConsentStore `Value` strings (`Allow`, `Deny`, `Prompt`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Switches {
    /// `HKLM\...\ConsentStore\<cap>\Value`: "<Capability> access for this device".
    pub device: Option<String>,
    /// `HKCU\...\ConsentStore\<cap>\Value`: "Let apps access your <capability>".
    pub apps: Option<String>,
    /// `HKCU\...\ConsentStore\<cap>\NonPackaged\Value`: "Let desktop apps access".
    pub desktop_apps: Option<String>,
    /// `HKLM\SOFTWARE\Policies\Microsoft\Windows\AppPrivacy\LetAppsAccess*`:
    /// 0 user in control, 1 force allow, 2 force deny.
    pub policy: Option<u32>,
}

fn switch_word(v: Option<&str>) -> &'static str {
    match v {
        Some(v) if v.eq_ignore_ascii_case("deny") => "off",
        Some(v) if v.eq_ignore_ascii_case("prompt") => "ask",
        // Windows treats a missing value as allowed.
        _ => "on",
    }
}

/// One informational finding describing a capability's switches.
pub fn assess_switches(meta: &CheckMeta, capability: Capability, s: &Switches) -> Finding {
    let cap = capability.label();
    let policy = match s.policy {
        Some(1) => Some("policy forces allow"),
        Some(2) => Some("policy forces deny"),
        _ => None,
    };
    let mut summary = format!(
        "{}: {} for this device, apps {}, desktop apps {}",
        capitalise(cap),
        switch_word(s.device.as_deref()),
        switch_word(s.apps.as_deref()),
        switch_word(s.desktop_apps.as_deref())
    );
    if let Some(p) = policy {
        summary.push_str(&format!(" ({p})"));
    }
    let key = match s.policy {
        Some(1) => "sum.hw.privacy.switches.state_allow",
        Some(2) => "sum.hw.privacy.switches.state_deny",
        _ => "sum.hw.privacy.switches.state",
    };
    let capital = capitalise(cap);
    let args = [
        ("cap", capital.as_str()),
        ("device", switch_word(s.device.as_deref())),
        ("apps", switch_word(s.apps.as_deref())),
        ("desktop", switch_word(s.desktop_apps.as_deref())),
    ];
    let mut f = meta.pass(summary).key(key, &args).with_severity(Severity::Info).evidence(SUBJECT, cap);
    for (k, v) in [("device", &s.device), ("apps", &s.apps), ("desktop_apps", &s.desktop_apps)] {
        f = f.evidence(k, v.as_deref().unwrap_or("(not set: Allow)"));
    }
    if let Some(p) = s.policy {
        f = f.evidence("policy", p);
    }
    f
}

fn capitalise(s: &str) -> String {
    let mut c = s.chars();
    c.next().map(|f| f.to_uppercase().chain(c).collect()).unwrap_or_default()
}

#[cfg(test)]
mod tests {

    use khandaq_core::{Domain, Targets};

    use super::*;

    fn meta() -> CheckMeta {
        CheckMeta {
            id: "hw.privacy.microphone",
            title: "t",
            domain: Domain::Hardware,
            targets: Targets::ALL,
            severity: Severity::Medium,
            description: "d",
            requires_admin: false,
            interval: std::time::Duration::from_secs(1),
        }
    }

    fn utc_local(d: UtcTimestamp) -> CivilDateTime {
        d.naive_utc()
    }

    fn usage(app: &str, path: Option<&str>, sig: Signature) -> AppUsage {
        AppUsage {
            capability: Capability::Microphone,
            app: app.into(),
            key: path.map(|p| p.replace('\\', "#")),
            path: path.map(Into::into),
            packaged: false,
            user: None,
            user_sid: None,
            last_start: None,
            last_stop: None,
            in_use: false,
            denied: false,
            pid: None,
            signature: sig,
        }
    }

    #[test]
    fn filetime_conversion() {
        assert_eq!(filetime_to_utc(0), None);
        // 1970-01-01T00:00:00Z
        assert_eq!(filetime_to_utc(116_444_736_000_000_000), UtcTimestamp::from_timestamp(0, 0));
        // 2026-10-31T03:12:00.5Z
        let t = UtcTimestamp::from_ymd_and_hms(2026, 10, 31, 3, 12, 0).unwrap() + TimeDelta::milliseconds(500);
        let ft = (t.timestamp() as u64 + 11_644_473_600) * 10_000_000 + 5_000_000;
        assert_eq!(filetime_to_utc(ft), Some(t));
    }

    #[test]
    fn nonpackaged_paths_decode() {
        let key = r"C:#Users#example3#AppData#Roaming#Updater#updater.exe";
        let path = decode_nonpackaged(key);
        assert_eq!(path, r"C:\Users\example3\AppData\Roaming\Updater\updater.exe");
        assert_eq!(file_name(&path), "updater.exe");
        assert_eq!(file_name("/usr/bin/zoom"), "zoom");
        assert_eq!(package_display_name("MSTeams_8wekyb3d8bbwe"), "Microsoft Teams");
        assert_eq!(package_display_name("Contoso.App_1.0_x64__abc"), "Contoso.App_1.0_x64_");
        assert_eq!(package_display_name("NoUnderscore"), "NoUnderscore");
    }

    #[test]
    fn path_locations() {
        assert_eq!(PathLocation::of(r"C:\Users\a\AppData\Local\Temp\x\a.exe"), PathLocation::Temp);
        assert_eq!(PathLocation::of(r"C:\Windows\Temp\a.exe"), PathLocation::Temp);
        assert_eq!(PathLocation::of(r"C:\Users\a\AppData\Roaming\Zoom\bin\Zoom.exe"), PathLocation::AppData);
        assert_eq!(PathLocation::of(r"C:\Program Files\App\a.exe"), PathLocation::Normal);
        assert_eq!(PathLocation::of("/tmp/.x/rec"), PathLocation::Temp);
        assert_eq!(PathLocation::of("/dev/shm/rec"), PathLocation::Temp);
        assert_eq!(PathLocation::of("/usr/bin/firefox"), PathLocation::Normal);
    }

    #[test]
    fn in_use_rule() {
        let t = Some(UtcTimestamp::now());
        assert!(in_use(t, None));
        assert!(!in_use(t, t));
        assert!(!in_use(None, None));
    }

    #[test]
    fn night_rule() {
        let d = |h, m| khandaq_time::date(2026, 10, 31).unwrap().at(h, m, 0, 0);
        assert!(is_night(d(0, 0)) && is_night(d(3, 12)) && is_night(d(4, 59)));
        assert!(!is_night(d(5, 0)) && !is_night(d(23, 59)));
    }

    #[test]
    fn unsigned_appdata_app_at_night_warns_with_fix() {
        let now = UtcTimestamp::from_ymd_and_hms(2026, 10, 31, 10, 42, 0).unwrap();
        let mut u = usage("updater.exe", Some(r"C:\Users\a\AppData\Roaming\x\updater.exe"), Signature::Unsigned);
        u.last_start = Some(UtcTimestamp::from_ymd_and_hms(2026, 10, 31, 3, 12, 0).unwrap());
        u.last_stop = Some(UtcTimestamp::from_ymd_and_hms(2026, 10, 31, 3, 20, 0).unwrap());
        let f = assess(&meta(), Capability::Microphone, &[u], now, utc_local);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].status, Status::Warn);
        assert_eq!(f[0].summary, "updater.exe (unsigned) used the microphone at 03:12 — at night");
        assert_eq!(f[0].evidence["subject"], "updater.exe");
        assert!(f[0].evidence.contains_key("note"));
        let fix = f[0].fix.as_ref().unwrap();
        assert_eq!(fix.action_id, "hw.privacy.block_app");
        assert_eq!(fix.args["capability"], "microphone");
        assert_eq!(fix.args["app"], r"C:#Users#a#AppData#Roaming#x#updater.exe");
    }

    #[test]
    fn signed_apps_pass_and_temp_warns() {
        let now = UtcTimestamp::from_ymd_and_hms(2026, 10, 31, 10, 42, 0).unwrap();
        let start = Some(UtcTimestamp::from_ymd_and_hms(2026, 10, 31, 10, 31, 0).unwrap());
        let mut teams = usage("Microsoft Teams", None, Signature::NotChecked);
        teams.key = Some("MSTeams_8wekyb3d8bbwe".into());
        teams.packaged = true;
        teams.last_start = start;
        teams.in_use = true;
        let mut zoom = usage("Zoom.exe", Some(r"C:\Users\a\AppData\Roaming\Zoom\bin\Zoom.exe"), Signature::Signed);
        zoom.last_start = Some(UtcTimestamp::from_ymd_and_hms(2026, 10, 28, 15, 30, 0).unwrap());
        let mut tmp = usage("rec.exe", Some(r"C:\Windows\Temp\rec.exe"), Signature::Signed);
        tmp.last_start = Some(UtcTimestamp::from_ymd_and_hms(2026, 9, 2, 12, 0, 0).unwrap()); // 2 months, suspicious: kept
        let mut ancient = usage("x.exe", Some(r"C:\Windows\Temp\x.exe"), Signature::Unsigned);
        ancient.last_start = Some(UtcTimestamp::from_ymd_and_hms(2026, 1, 2, 12, 0, 0).unwrap()); // 10 months: dropped
        let mut old = usage("old.exe", Some(r"C:\Program Files\old.exe"), Signature::Signed);
        old.last_start = Some(UtcTimestamp::from_ymd_and_hms(2026, 9, 2, 12, 0, 0).unwrap()); // 2 months, fine: dropped

        let f = assess(&meta(), Capability::Microphone, &[zoom, tmp, old, ancient, teams], now, utc_local);
        let summaries: Vec<_> = f.iter().map(|f| (f.status, f.summary.as_str())).collect();
        assert_eq!(
            summaries,
            [
                (Status::Pass, "Microsoft Teams is using the microphone now (since 10:31)"),
                (Status::Pass, "Zoom.exe used the microphone at 28 Oct 15:30"),
                (Status::Warn, "rec.exe (runs from a temp folder) used the microphone at 2 Sep 12:00"),
            ]
        );
    }

    #[test]
    fn location_never_warns_and_empty_passes() {
        let now = UtcTimestamp::now();
        let mut u = usage("x.exe", Some(r"C:\Windows\Temp\x.exe"), Signature::Unsigned);
        u.capability = Capability::Location;
        u.last_start = Some(now);
        let m = meta();
        assert_eq!(assess(&m, Capability::Location, &[u.clone()], now, utc_local)[0].status, Status::Pass);
        let none = assess(&m, Capability::Camera, &[u], now, utc_local);
        assert_eq!(none.len(), 1);
        assert_eq!(none[0].summary, "No app used the camera in the last 30 days");
    }

    #[test]
    fn denied_apps_have_no_fix_and_linux_deleted_binaries_warn() {
        let now = UtcTimestamp::now();
        let mut u = usage("rec", Some("/home/a/.cache/rec (deleted)"), Signature::NotChecked);
        u.key = None;
        u.in_use = true;
        let f = assess(&meta(), Capability::Microphone, &[u], now, utc_local);
        assert_eq!(f[0].status, Status::Warn);
        assert!(f[0].fix.is_none());
        assert_eq!(f[0].summary, "rec (file deleted) is using the microphone now");

        let mut d = usage("a.exe", Some(r"C:\Program Files\a.exe"), Signature::Signed);
        d.denied = true;
        d.last_start = Some(now);
        let f = assess(&meta(), Capability::Microphone, &[d], now, utc_local);
        assert!(f[0].fix.is_none() && f[0].summary.ends_with("; now blocked"));
    }

    #[test]
    fn switches_summary() {
        let s = Switches { device: Some("Allow".into()), apps: Some("Deny".into()), desktop_apps: None, policy: Some(2) };
        let f = assess_switches(&meta(), Capability::Camera, &s);
        assert_eq!(f.summary, "Camera: on for this device, apps off, desktop apps on (policy forces deny)");
        assert_eq!(f.evidence["desktop_apps"], "(not set: Allow)");
    }

    #[test]
    fn capability_parsing() {
        assert_eq!(Capability::parse("Webcam"), Some(Capability::Camera));
        assert_eq!(Capability::parse("mic"), Some(Capability::Microphone));
        assert_eq!(Capability::parse("contacts"), None);
    }
}
