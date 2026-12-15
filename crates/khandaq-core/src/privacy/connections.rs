//! Every place Al-Khandaq connects to, in one list.
//!
//! Each [`Destination`] says who receives the connection, why, what it
//! carries, how often, and whether it happens without anyone turning it on.
//! The code that connects takes its address from here ([`Destination::url`])
//! and asks [`allowed`] first, so a connection cannot exist without an entry.
//! The app shows the list (agent IPC `connections`), and
//! `docs/privacy-connections.md` is generated from it ([`markdown`]); a test
//! fails when either drifts.
//!
//! The rule: a download that reveals only the computer's IP address and the
//! app's version may be on by default, but is listed. Anything that sends
//! data about this machine (program lists, file hashes, email addresses) is
//! off until someone turns it on ([`Destination::machine_data`]).

use std::collections::BTreeMap;
use std::sync::RwLock;

use serde::{Deserialize, Serialize};

/// What turns a connection on or off.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Switch {
    /// No switch of its own: it happens whenever the feature it serves runs.
    Always,
    /// "Send my program list" in Settings, Privacy (`[privacy] nvd_lookups`).
    SoftwareLookups,
    /// A setting of its own, named in [`Destination::setting`].
    Setting,
    /// Only when a person starts it (an action, or something they type).
    PersonAsks,
    /// Only where an administrator configured the address.
    AdminSets,
    /// The operating system's own updater, which Al-Khandaq asks to look.
    OperatingSystem,
}

/// One place Al-Khandaq connects to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Destination {
    /// Stable id (`privacy.conn.<id>.*` in the app's strings).
    pub id: &'static str,
    /// What the person would call it.
    pub name: &'static str,
    /// Host names contacted; empty where an administrator sets the address.
    pub hosts: &'static [&'static str],
    /// The address the code uses; empty when it is not fixed.
    pub url: &'static str,
    /// Who runs the service.
    pub operator: &'static str,
    pub purpose: &'static str,
    /// Everything the service receives.
    pub data_sent: &'static str,
    pub frequency: &'static str,
    /// Happens on a fresh install without anyone turning it on.
    pub default_on: bool,
    /// Sends something about this machine beyond its IP address and the app's version.
    pub machine_data: bool,
    pub switch: Switch,
    /// Where to turn it on or off.
    pub setting: &'static str,
    pub platforms: &'static str,
    /// Checks, monitors and actions that make the connection.
    pub used_by: &'static [&'static str],
}

/// Whether a destination is in force on this machine now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// Connects on its own when its feature runs.
    On,
    Off,
    /// Connects only when a person starts it.
    OnRequest,
    /// Needs an address an administrator has not set.
    NotConfigured,
}

/// A destination with its state, as the app receives it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Connection {
    #[serde(flatten)]
    pub destination: Destination,
    pub state: State,
}

const ALL: &str = "Windows, Linux, macOS";

pub const UPDATES: Destination = Destination {
    id: "updates",
    name: "Al-Khandaq update server",
    hosts: &["downloads.al-khandaq.com"],
    url: "https://downloads.al-khandaq.com/al-khandaq",
    operator: "Akhund Baba, the publisher of Al-Khandaq",
    purpose: "Checks for new versions of Al-Khandaq and downloads the signed content bundle: detection rules, threat lists and vulnerability data, so most checks need no other service.",
    data_sent: "Your IP address, the app's version (in the User-Agent) and the update channel name. No installation id and nothing about this computer.",
    frequency: "Every 6 hours by default.",
    default_on: true,
    machine_data: false,
    switch: Switch::Setting,
    setting: "agent.toml: [update] enabled = false stops it; content = false stops only the content bundle; url points it at your own mirror.",
    platforms: ALL,
    used_by: &["agent.update", "agent.content"],
};

pub const KEV: Destination = Destination {
    id: "kev",
    name: "CISA Known Exploited Vulnerabilities",
    hosts: &["www.cisa.gov"],
    url: "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    operator: "CISA (United States)",
    purpose: "Downloads the public list of vulnerabilities attackers are using now, to raise the severity of those flaws.",
    data_sent: "Your IP address and the app's version (in the User-Agent).",
    frequency: "At most once a day, and not while the content bundle's copy is less than a day old.",
    default_on: true,
    machine_data: false,
    switch: Switch::Always,
    setting: "No switch. With the content bundle installed it is rarely needed.",
    platforms: ALL,
    used_by: &["sw.vuln.kev", "sw.vuln.apps", "sw.vuln.osv"],
};

pub const LOLDRIVERS: Destination = Destination {
    id: "loldrivers",
    name: "LOLDrivers",
    hosts: &["www.loldrivers.io"],
    url: "https://www.loldrivers.io/api/drivers.json",
    operator: "The LOLDrivers project (magicsword-io)",
    purpose: "Downloads the public list of vulnerable and malicious Windows drivers.",
    data_sent: "Your IP address and the app's version (in the User-Agent).",
    frequency: "At most once a week, and not while the content bundle carries the list.",
    default_on: true,
    machine_data: false,
    switch: Switch::Always,
    setting: "No switch. With the content bundle installed it is rarely needed.",
    platforms: "Windows",
    used_by: &["sw.drivers.vulnerable"],
};

pub const YARA_FORGE: Destination = Destination {
    id: "yara_forge",
    name: "YARA Forge rule pack (GitHub)",
    hosts: &["api.github.com", "github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com"],
    url: "https://github.com/YARAHQ/yara-forge",
    operator: "GitHub (Microsoft), hosting the YARA Forge project",
    purpose: "Downloads the pinned malware scanning rule pack when no rule pack and no content bundle is installed yet.",
    data_sent: "Your IP address and the app's version (in the User-Agent).",
    frequency: "Once, on a computer with no rules yet; again only when an administrator runs Update malware scanning rules.",
    default_on: true,
    machine_data: false,
    switch: Switch::Setting,
    setting: "Malware scanning settings: auto_install_rules = false.",
    platforms: ALL,
    used_by: &["av.rules.update", "agent.content"],
};

pub const UPNP: Destination = Destination {
    id: "upnp",
    name: "Your router (UPnP)",
    hosts: &["239.255.255.250:1900 (SSDP, local network)", "your router's own address"],
    url: "",
    operator: "Your router, on your local network",
    purpose: "Asks the router whether UPnP is on and which ports it has opened to the internet.",
    data_sent: "A standard UPnP discovery message and port-mapping queries. Nothing leaves your local network.",
    frequency: "With each network scan.",
    default_on: true,
    machine_data: false,
    switch: Switch::Always,
    setting: "No switch.",
    platforms: ALL,
    used_by: &["net.router.upnp"],
};

pub const DNS: Destination = Destination {
    id: "dns",
    name: "Your DNS server",
    hosts: &["the DNS server this computer uses"],
    url: "",
    operator: "Whoever runs your DNS (usually your router or internet provider)",
    purpose: "Looks up again the addresses of remote-access services this computer has already contacted, to tell which app is connected.",
    data_sent: "Names already in this computer's DNS cache. Usually answered from that cache without leaving the computer.",
    frequency: "With each remote-access check.",
    default_on: true,
    machine_data: false,
    switch: Switch::Always,
    setting: "No switch.",
    platforms: "Windows",
    used_by: &["sw.remote.installed", "sw.remote.started"],
};

pub const WINDOWS_UPDATE: Destination = Destination {
    id: "windows_update",
    name: "Windows Update (or your WSUS)",
    hosts: &["Microsoft's Windows Update servers, or your organisation's WSUS"],
    url: "",
    operator: "Microsoft, or your organisation",
    purpose: "Asks Windows to refresh its list of pending updates, so the update check is quick and current.",
    data_sent: "What Windows Update itself sends; Al-Khandaq adds nothing.",
    frequency: "Every 6 hours, never on a metered connection.",
    default_on: true,
    machine_data: false,
    switch: Switch::OperatingSystem,
    setting: "Windows Update policy controls it.",
    platforms: "Windows",
    used_by: &["os.update.refresh", "os.update.pending"],
};

pub const WINGET: Destination = Destination {
    id: "winget",
    name: "winget sources",
    hosts: &["the sources winget is configured with (by default Microsoft's)"],
    url: "",
    operator: "Microsoft, or the sources you added to winget",
    purpose: "Asks winget which installed programs have updates, and installs them when someone approves.",
    data_sent: "What winget itself sends; Al-Khandaq adds nothing.",
    frequency: "With each scan, and when updates are installed.",
    default_on: true,
    machine_data: false,
    switch: Switch::OperatingSystem,
    setting: "winget's own settings control it.",
    platforms: "Windows",
    used_by: &["sw.winget.upgrades", "sw.package.upgrade"],
};

pub const SYSTEM_UPDATES: Destination = Destination {
    id: "system_updates",
    name: "Ubuntu and macOS update servers",
    hosts: &["the apt, snap and Flatpak sources (such as Flathub) configured on Ubuntu", "Apple's software update servers on macOS"],
    url: "",
    operator: "Canonical, Flathub, Apple, or your mirrors",
    purpose: "Lists pending system updates (macOS) and plans and installs updates someone approved (apt, snap, Flatpak, softwareupdate).",
    data_sent: "What apt, snap, Flatpak or softwareupdate themselves send; Al-Khandaq adds nothing.",
    frequency: "With each scan on macOS; on Ubuntu only when updates are planned or installed.",
    default_on: true,
    machine_data: false,
    switch: Switch::OperatingSystem,
    setting: "The system's own update settings control it.",
    platforms: "Linux, macOS",
    used_by: &["os.update.pending", "sw.package.upgrade"],
};

pub const NVD: Destination = Destination {
    id: "nvd",
    name: "NVD (National Vulnerability Database)",
    hosts: &["services.nvd.nist.gov"],
    url: "https://services.nvd.nist.gov/rest/json/cves/2.0",
    operator: "NIST (United States)",
    purpose: "Looks up known flaws in your programs when the content bundle's vulnerability data is missing or older than two weeks.",
    data_sent: "The names and versions of installed programs Al-Khandaq recognises, your IP address, and your NVD API key if you set one.",
    frequency: "With each scan; each answer is reused for a day.",
    default_on: false,
    machine_data: true,
    switch: Switch::SoftwareLookups,
    setting: "Settings, Privacy: Send my program list (agent.toml: [privacy] nvd_lookups).",
    platforms: "Windows",
    used_by: &["sw.vuln.apps"],
};

pub const EPSS: Destination = Destination {
    id: "epss",
    name: "FIRST EPSS",
    hosts: &["api.first.org"],
    url: "https://api.first.org/data/v1/epss",
    operator: "FIRST (an international body of security teams)",
    purpose: "Gets the likelihood that each flaw found in your programs will be exploited, to rank them.",
    data_sent: "The CVE numbers found for your programs, and your IP address.",
    frequency: "With each scan, for numbers the content bundle does not have; each answer is reused for a day.",
    default_on: false,
    machine_data: true,
    switch: Switch::SoftwareLookups,
    setting: "Settings, Privacy: Send my program list (agent.toml: [privacy] nvd_lookups).",
    platforms: "Windows",
    used_by: &["sw.vuln.apps"],
};

pub const OSV: Destination = Destination {
    id: "osv",
    name: "OSV.dev",
    hosts: &["api.osv.dev"],
    url: "https://api.osv.dev/v1",
    operator: "Google, for the Open Source Vulnerabilities project",
    purpose: "Looks up known flaws in installed Ubuntu packages when the content bundle has no current Ubuntu vulnerability data.",
    data_sent: "The name and version of every installed Ubuntu package (kernel packages excepted), the Ubuntu release and whether it uses Ubuntu Pro or FIPS, and your IP address.",
    frequency: "Every 6 hours; each answer is reused for a day.",
    default_on: false,
    machine_data: true,
    switch: Switch::SoftwareLookups,
    setting: "Settings, Privacy: Send my program list (agent.toml: [privacy] nvd_lookups).",
    platforms: "Linux (Ubuntu)",
    used_by: &["sw.vuln.osv"],
};

pub const HASHLOOKUP: Destination = Destination {
    id: "hashlookup",
    name: "CIRCL hashlookup",
    hosts: &["hashlookup.circl.lu"],
    url: "https://hashlookup.circl.lu/lookup/sha256/",
    operator: "CIRCL (Luxembourg)",
    purpose: "Asks whether a file that malware scanning finds mildly suspicious is a known, legitimate file (NSRL), to avoid false alarms.",
    data_sent: "The SHA-256 hash of that file, and your IP address.",
    frequency: "Only for files that malware scanning flags at its lowest level.",
    default_on: false,
    machine_data: true,
    switch: Switch::Setting,
    setting: "Malware scanning settings: known_good_online = true.",
    platforms: ALL,
    used_by: &["av.scan"],
};

pub const PWNED_PASSWORDS: Destination = Destination {
    id: "pwned_passwords",
    name: "Have I Been Pwned: Pwned Passwords",
    hosts: &["api.pwnedpasswords.com"],
    url: "https://api.pwnedpasswords.com/range/",
    operator: "Have I Been Pwned (Troy Hunt)",
    purpose: "Tells you whether a password you type has appeared in a data breach.",
    data_sent: "The first 5 characters of the password's SHA-1 hash, never the password, and your IP address.",
    frequency: "Only when you check a password.",
    default_on: false,
    machine_data: true,
    switch: Switch::PersonAsks,
    setting: "Only runs when you use the breach check in the app.",
    platforms: ALL,
    used_by: &["breach.password"],
};

pub const HIBP_ACCOUNT: Destination = Destination {
    id: "hibp_account",
    name: "Have I Been Pwned: breached accounts",
    hosts: &["haveibeenpwned.com"],
    url: "https://haveibeenpwned.com/api/v3/breachedaccount/",
    operator: "Have I Been Pwned (Troy Hunt)",
    purpose: "Tells you whether an email address you type appears in known data breaches.",
    data_sent: "The email address you type, your own HIBP API key, and your IP address.",
    frequency: "Only when you check an address.",
    default_on: false,
    machine_data: true,
    switch: Switch::PersonAsks,
    setting: "Only offered when you enter your own HIBP API key.",
    platforms: ALL,
    used_by: &["breach.account"],
};

pub const ABUSE_CH: Destination = Destination {
    id: "abuse_ch",
    name: "abuse.ch SSL Blacklist and Feodo Tracker",
    hosts: &["sslbl.abuse.ch", "feodotracker.abuse.ch"],
    url: "https://sslbl.abuse.ch",
    operator: "abuse.ch (Switzerland)",
    purpose: "Downloads fresh copies of two public lists of malicious certificates and command-and-control servers. Copies ship with the app.",
    data_sent: "Your IP address and the app's version (in the User-Agent).",
    frequency: "Only when an administrator runs Update known-bad lists.",
    default_on: false,
    machine_data: false,
    switch: Switch::PersonAsks,
    setting: "Only runs as the Update known-bad lists action.",
    platforms: ALL,
    used_by: &["av.iocs.update"],
};

pub const WEBHOOK: Destination = Destination {
    id: "webhook",
    name: "Your webhook",
    hosts: &[],
    url: "",
    operator: "Whoever runs the address the administrator set",
    purpose: "Sends alerts to a chat or ticket system.",
    data_sent: "Findings and events as exports show them (names hidden when Hide names is on).",
    frequency: "When something worth an alert happens.",
    default_on: false,
    machine_data: true,
    switch: Switch::AdminSets,
    setting: "agent.toml: [webhook] url.",
    platforms: ALL,
    used_by: &["agent.webhook"],
};

pub const SYSLOG: Destination = Destination {
    id: "syslog",
    name: "Your syslog or SIEM server",
    hosts: &[],
    url: "",
    operator: "Whoever runs the server the administrator set",
    purpose: "Sends security events to a central log.",
    data_sent: "Events and findings as exports show them (names hidden when Hide names is on), with this computer's name unless that is hidden too.",
    frequency: "As events happen.",
    default_on: false,
    machine_data: true,
    switch: Switch::AdminSets,
    setting: "agent.toml: [syslog] server.",
    platforms: ALL,
    used_by: &["agent.siem"],
};

/// Every destination, in the order the app and the document list them.
pub const DESTINATIONS: &[&Destination] = &[
    &UPDATES,
    &KEV,
    &LOLDRIVERS,
    &YARA_FORGE,
    &UPNP,
    &DNS,
    &WINDOWS_UPDATE,
    &WINGET,
    &SYSTEM_UPDATES,
    &NVD,
    &EPSS,
    &OSV,
    &HASHLOOKUP,
    &PWNED_PASSWORDS,
    &HIBP_ACCOUNT,
    &ABUSE_CH,
    &WEBHOOK,
    &SYSLOG,
];

/// The destination with this id.
pub fn find(id: &str) -> Option<&'static Destination> {
    DESTINATIONS.iter().copied().find(|d| d.id == id)
}

/// States the agent sets from its configuration (update server, webhook,
/// antivirus settings...). Absent: the destination's default.
static STATES: RwLock<BTreeMap<&'static str, State>> = RwLock::new(BTreeMap::new());

/// Records what this machine's configuration says about `d`.
pub fn set_state(d: &Destination, state: State) {
    STATES.write().unwrap_or_else(|e| e.into_inner()).insert(d.id, state);
}

/// Whether `d` is in force now.
pub fn state(d: &Destination) -> State {
    if d.switch == Switch::SoftwareLookups {
        return if super::nvd_lookups() { State::On } else { State::Off };
    }
    if let Some(s) = STATES.read().unwrap_or_else(|e| e.into_inner()).get(d.id) {
        return *s;
    }
    match d.switch {
        Switch::PersonAsks => State::OnRequest,
        Switch::AdminSets => State::NotConfigured,
        _ if d.default_on => State::On,
        _ => State::Off,
    }
}

/// May the code connect to `d` now? Asked before every connection; for a
/// destination a person starts, asked when they start it.
pub fn allowed(d: &Destination) -> bool {
    matches!(state(d), State::On | State::OnRequest)
}

/// The whole list with this machine's states, for the app.
pub fn connections() -> Vec<Connection> {
    DESTINATIONS.iter().map(|d| Connection { destination: **d, state: state(d) }).collect()
}

/// The app's string keys for a destination's texts and their English.
pub fn strings(d: &Destination) -> [(String, &'static str); 6] {
    let key = |field: &str| format!("privacy.conn.{}.{field}", d.id);
    [
        (key("name"), d.name),
        (key("purpose"), d.purpose),
        (key("data"), d.data_sent),
        (key("frequency"), d.frequency),
        (key("setting"), d.setting),
        (key("operator"), d.operator),
    ]
}

fn switch_text(s: Switch) -> &'static str {
    match s {
        Switch::Always => "Always, when its feature runs",
        Switch::SoftwareLookups => "Send my program list (Settings, Privacy)",
        Switch::Setting => "Its own setting",
        Switch::PersonAsks => "Only when a person starts it",
        Switch::AdminSets => "Only where an administrator sets it up",
        Switch::OperatingSystem => "The operating system's own updater",
    }
}

/// `docs/privacy-connections.md`.
pub fn markdown() -> String {
    let mut out = String::new();
    out.push_str("# Every connection Al-Khandaq makes\n\n");
    out.push_str("<!-- Generated from crates/khandaq-core/src/privacy/connections.rs. Do not edit by hand:\n");
    out.push_str("     change the registry, then run `KHANDAQ_BLESS=1 cargo test -p khandaq-core --test connections`. -->\n\n");
    out.push_str("Al-Khandaq sends no telemetry and no crash reports. These are all the places it connects to.\n");
    out.push_str("The app lists them too, with what is on for this computer (Settings, Privacy).\n\n");
    out.push_str("The rule: a download that reveals only your IP address and the app's version may be on by default, ");
    out.push_str("and is listed here. Anything that sends data about your computer (program lists, file hashes, email ");
    out.push_str("addresses) stays off until you or your administrator turn it on.\n\n");

    type InGroup = fn(&Destination) -> bool;
    let groups: [(&str, InGroup); 3] = [
        ("On by default", |d| d.default_on && d.switch != Switch::OperatingSystem),
        ("Through the operating system's own updaters", |d| d.switch == Switch::OperatingSystem),
        ("Off until you turn it on", |d| !d.default_on),
    ];
    out.push_str("## Summary\n\n| Service | Address | Sends data about this computer | On by default |\n|---|---|---|---|\n");
    for d in DESTINATIONS {
        let hosts = if d.hosts.is_empty() { "set by your administrator".to_string() } else { d.hosts.join(", ") };
        out.push_str(&format!(
            "| [{}](#{}) | {} | {} | {} |\n",
            d.name,
            d.id.replace('_', "-"),
            hosts,
            if d.machine_data { "Yes" } else { "No" },
            if d.default_on { "Yes" } else { "No" }
        ));
    }
    for (title, wanted) in groups {
        out.push_str(&format!("\n## {title}\n"));
        for d in DESTINATIONS.iter().filter(|d| wanted(d)) {
            out.push_str(&format!("\n<a id=\"{}\"></a>\n### {}\n\n", d.id.replace('_', "-"), d.name));
            let hosts = if d.hosts.is_empty() { "Set by your administrator".to_string() } else { d.hosts.join(", ") };
            for (label, value) in [
                ("Address", hosts.as_str()),
                ("Run by", d.operator),
                ("Why", d.purpose),
                ("What it receives", d.data_sent),
                ("How often", d.frequency),
                ("Switch", switch_text(d.switch)),
                ("Turn it on or off", d.setting),
                ("Platforms", d.platforms),
            ] {
                out.push_str(&format!("- **{label}:** {value}\n"));
            }
            out.push_str(&format!("- **Used by:** `{}`\n", d.used_by.join("`, `")));
        }
    }
    out.push_str("\n## Not listed\n\n");
    out.push_str("- Links you click in the app open in your browser; that is your browser's connection, not Al-Khandaq's.\n");
    out.push_str("- The fleet console for organisations is a separate product and is not covered here; the agent does not connect to it yet. When it does, an upload's AI tool inventory holds names, versions, ports, setting names and counts only, never paths, user names, settings files or secrets (admin guide section 12.3).\n");
    out.push_str("- A proxy set in agent.toml ([network] proxy) carries the connections above; it sees the same as your network does.\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_unique_and_found() {
        for (i, d) in DESTINATIONS.iter().enumerate() {
            assert!(DESTINATIONS[..i].iter().all(|o| o.id != d.id), "duplicate id {}", d.id);
            assert_eq!(find(d.id), Some(*d));
            assert!(d.id.chars().all(|c| c.is_ascii_lowercase() || c == '_'), "{}", d.id);
        }
    }

    #[test]
    fn nothing_that_sends_machine_data_is_on_by_default() {
        for d in DESTINATIONS {
            assert!(!(d.machine_data && d.default_on), "{} sends machine data but is on by default", d.id);
        }
    }

    #[test]
    fn every_entry_is_filled_in() {
        for d in DESTINATIONS {
            for (field, text) in [
                ("name", d.name),
                ("operator", d.operator),
                ("purpose", d.purpose),
                ("data_sent", d.data_sent),
                ("frequency", d.frequency),
                ("setting", d.setting),
                ("platforms", d.platforms),
            ] {
                assert!(!text.trim().is_empty(), "{}.{field} is empty", d.id);
            }
            assert!(!d.used_by.is_empty(), "{} names no user", d.id);
            assert_eq!(d.hosts.is_empty(), d.switch == Switch::AdminSets, "{}: only admin-set addresses have no host", d.id);
            if !d.url.is_empty() {
                let host = d.url.trim_start_matches("https://").split(['/', ':']).next().unwrap_or("");
                assert!(d.hosts.contains(&host), "{}: url host {host} is not in hosts", d.id);
                assert!(d.url.starts_with("https://"), "{}: not https", d.id);
            }
        }
    }

    /// Serial: the switches are process-wide.
    #[test]
    fn states_follow_switches_and_configuration() {
        super::super::set_nvd_lookups(false);
        assert_eq!(state(&OSV), State::Off);
        assert!(!allowed(&OSV) && !allowed(&NVD) && !allowed(&EPSS));
        super::super::set_nvd_lookups(true);
        assert!(allowed(&OSV) && allowed(&NVD) && allowed(&EPSS));
        super::super::set_nvd_lookups(false);

        assert_eq!(state(&KEV), State::On);
        assert_eq!(state(&PWNED_PASSWORDS), State::OnRequest);
        assert!(allowed(&PWNED_PASSWORDS));
        assert_eq!(state(&WEBHOOK), State::NotConfigured);
        assert!(!allowed(&WEBHOOK));
        assert_eq!(state(&HASHLOOKUP), State::Off);

        set_state(&UPDATES, State::Off);
        assert!(!allowed(&UPDATES));
        set_state(&UPDATES, State::On);
        assert!(allowed(&UPDATES));

        let list = connections();
        assert_eq!(list.len(), DESTINATIONS.len());
        let json = serde_json::to_value(&list[0]).unwrap();
        assert_eq!(json["id"], "updates");
        assert_eq!(json["state"], "on");
        assert_eq!(json["switch"], "setting");
    }
}
