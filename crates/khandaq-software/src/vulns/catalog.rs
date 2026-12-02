//! The curated product table: how to recognise a common Windows program in
//! the Uninstall registry, what NVD calls it (CPE vendor:product, checked
//! against the NVD CPE dictionary on 2026-11-05), its OSV package where one
//! exists, its winget id, and how to turn its `DisplayVersion` into the
//! version vendors publish advisories for.

use crate::inventory::InstalledApp;
use crate::tokens;

/// How a registry `DisplayVersion` maps to the advisory version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Norm {
    /// Digits and dots as written, trailing `.0` components dropped
    /// (`24.09.00.0` -> `24.09`, `0.81.0.0` -> `0.81`).
    AsIs,
    /// Only the first `n` components (`.NET 6.0.36.34214` -> `6.0.36`,
    /// Git for Windows `2.47.0.2` -> `2.47.0`).
    First(usize),
    /// python.org installers write `3.10.6150.0` for 3.10.6 (micro * 1000 + build).
    Python,
    /// Oracle Java 8 writes `8.0.4310.11` for 8u431; NVD names it `1.8.0` `update_431`.
    /// Java 9 and later: first three components.
    Java,
    /// Citrix installers write `24.5.0.131`; advisories and NVD name that
    /// release by its year and month, `2405`.
    YearMonth,
}

#[derive(Debug)]
pub struct Product {
    pub name: &'static str,
    /// Words that must all appear in the display name.
    pub name_words: &'static [&'static str],
    /// Words that mean a different program (helpers, plug-ins, launchers).
    pub exclude_words: &'static [&'static str],
    /// Words that must appear in the publisher, if any.
    pub publisher_words: &'static [&'static str],
    /// NVD CPE `(vendor, product)` pairs (CPE-escaped, e.g. `notepad\+\+`).
    pub cpes: &'static [(&'static str, &'static str)],
    /// OSV `(ecosystem, package)` pairs besides `("CPE", "vendor:product")`.
    pub osv: &'static [(&'static str, &'static str)],
    /// winget package id; `{major}` / `{minor}` are filled from the version.
    pub winget: Option<&'static str>,
    pub norm: Norm,
}

const fn p(
    name: &'static str,
    name_words: &'static [&'static str],
    exclude_words: &'static [&'static str],
    publisher_words: &'static [&'static str],
    cpes: &'static [(&'static str, &'static str)],
    winget: Option<&'static str>,
) -> Product {
    Product { name, name_words, exclude_words, publisher_words, cpes, osv: &[], winget, norm: Norm::AsIs }
}

const fn with_norm(mut product: Product, norm: Norm) -> Product {
    product.norm = norm;
    product
}

const fn with_osv(mut product: Product, osv: &'static [(&'static str, &'static str)]) -> Product {
    product.osv = osv;
    product
}

/// Most specific entries first: the first match wins.
pub const PRODUCTS: &[Product] = &[
    // Browsers and mail
    p(
        "Google Chrome",
        &["google", "chrome"],
        &["remote", "update", "beta", "dev", "canary"],
        &[],
        &[("google", "chrome")],
        Some("Google.Chrome"),
    ),
    p(
        "Microsoft Edge",
        &["microsoft", "edge"],
        &["webview2", "update", "beta", "dev", "canary"],
        &[],
        &[("microsoft", "edge_chromium")],
        Some("Microsoft.Edge"),
    ),
    p(
        "Mozilla Firefox ESR",
        &["firefox", "esr"],
        &["maintenance"],
        &["mozilla"],
        &[("mozilla", "firefox_esr")],
        Some("Mozilla.Firefox.ESR"),
    ),
    p("Mozilla Firefox", &["firefox"], &["maintenance", "esr"], &["mozilla"], &[("mozilla", "firefox")], Some("Mozilla.Firefox")),
    p("Mozilla Thunderbird", &["thunderbird"], &[], &["mozilla"], &[("mozilla", "thunderbird")], Some("Mozilla.Thunderbird")),
    p("Brave", &["brave"], &["update"], &["brave"], &[("brave", "brave")], Some("Brave.Brave")),
    p("Opera", &["opera"], &["gx", "air", "crypto"], &["opera"], &[("opera", "opera_browser")], Some("Opera.Opera")),
    // Office and documents
    p(
        "LibreOffice",
        &["libreoffice"],
        &["help", "pack"],
        &[],
        &[("libreoffice", "libreoffice")],
        Some("TheDocumentFoundation.LibreOffice"),
    ),
    p(
        "Adobe Acrobat Reader",
        &["adobe", "acrobat", "reader"],
        &["refresh", "manager"],
        &[],
        &[("adobe", "acrobat_reader_dc"), ("adobe", "acrobat_reader")],
        Some("Adobe.Acrobat.Reader.64-bit"),
    ),
    p(
        "Adobe Acrobat",
        &["adobe", "acrobat"],
        &["refresh", "manager", "reader"],
        &[],
        &[("adobe", "acrobat_dc"), ("adobe", "acrobat")],
        None,
    ),
    p("Foxit PDF Reader", &["foxit", "reader"], &[], &[], &[("foxit", "pdf_reader")], Some("Foxit.FoxitReader")),
    p("Foxit PDF Editor", &["foxit", "editor"], &[], &[], &[("foxit", "pdf_editor")], None),
    p("Adobe Photoshop", &["adobe", "photoshop"], &["elements"], &["adobe"], &[("adobe", "photoshop")], None),
    p("Adobe Illustrator", &["adobe", "illustrator"], &[], &["adobe"], &[("adobe", "illustrator")], None),
    // Communication
    p(
        "Zoom",
        &["zoom"],
        &["outlook", "plugin", "rooms", "addin"],
        &["zoom"],
        &[("zoom", "meetings"), ("zoom", "workplace")],
        Some("Zoom.Zoom"),
    ),
    p(
        "Microsoft Teams",
        &["microsoft", "teams"],
        &["meeting", "add", "machine", "wide"],
        &[],
        &[("microsoft", "teams")],
        Some("Microsoft.Teams"),
    ),
    p("Discord", &["discord"], &[], &["discord"], &[("discord", "discord")], Some("Discord.Discord")),
    p("Skype", &["skype"], &["business", "meetings"], &["microsoft", "skype"], &[("microsoft", "skype")], Some("Microsoft.Skype")),
    p("Cisco Webex", &["webex"], &["productivity", "tools"], &["cisco"], &[("cisco", "webex_meetings")], Some("Cisco.Webex")),
    p("Telegram Desktop", &["telegram", "desktop"], &[], &[], &[("telegram", "telegram_desktop")], Some("Telegram.TelegramDesktop")),
    p("Signal", &["signal"], &[], &["signal"], &[("signal", "signal-desktop")], Some("OpenWhisperSystems.Signal")),
    // Archivers
    p("7-Zip", &["7", "zip"], &[], &[], &[("7-zip", "7-zip")], Some("7zip.7zip")),
    p("WinRAR", &["winrar"], &[], &[], &[("rarlab", "winrar")], Some("RARLab.WinRAR")),
    // Runtimes and developer tools
    with_norm(p("Oracle JDK", &["java", "development", "kit"], &[], &["oracle"], &[("oracle", "jdk")], None), Norm::Java),
    with_norm(
        p(
            "Oracle Java",
            &["java"],
            &["auto", "updater", "development"],
            &["oracle"],
            &[("oracle", "jre")],
            Some("Oracle.JavaRuntimeEnvironment"),
        ),
        Norm::Java,
    ),
    with_norm(
        p(
            "Eclipse Temurin (OpenJDK)",
            &["temurin"],
            &[],
            &["adoptium"],
            &[("oracle", "openjdk"), ("eclipse", "temurin")],
            Some("EclipseAdoptium.Temurin.{major}.JDK"),
        ),
        Norm::First(3),
    ),
    with_osv(
        with_norm(
            p(
                "Python",
                &["python"],
                &["launcher", "documentation", "test", "tcl", "pip", "utility"],
                &["python", "software", "foundation"],
                &[("python", "python")],
                Some("Python.Python.{major}.{minor}"),
            ),
            Norm::Python,
        ),
        &[("Bitnami", "python")],
    ),
    with_osv(p("Node.js", &["node", "js"], &[], &["node"], &[("nodejs", "node.js")], Some("OpenJS.NodeJS")), &[("Bitnami", "node")]),
    with_osv(
        with_norm(
            p(
                "Git",
                &["git"],
                &["lfs", "extensions", "gui", "credential", "cola", "kraken", "github", "desktop"],
                &["git"],
                &[("git-scm", "git")],
                Some("Git.Git"),
            ),
            Norm::First(3),
        ),
        &[("Bitnami", "git")],
    ),
    with_osv(p("PHP", &["php"], &["manager", "storm", "tools"], &[], &[("php", "php")], None), &[("Bitnami", "php")]),
    p("Go", &["go", "programming", "language"], &[], &[], &[("golang", "go")], Some("GoLang.Go")),
    with_norm(
        p(
            "Microsoft .NET Runtime",
            &["microsoft", "net", "runtime"],
            &["sdk", "host", "targeting"],
            &["microsoft"],
            &[("microsoft", ".net")],
            Some("Microsoft.DotNet.Runtime.{major}"),
        ),
        Norm::First(3),
    ),
    p(
        "PowerShell 7",
        &["powershell"],
        &["preview", "module"],
        &["microsoft"],
        &[("microsoft", "powershell")],
        Some("Microsoft.PowerShell"),
    ),
    p(
        "Visual Studio Code",
        &["visual", "studio", "code"],
        &["insiders"],
        &["microsoft"],
        &[("microsoft", "visual_studio_code")],
        Some("Microsoft.VisualStudioCode"),
    ),
    p("Notepad++", &["notepad"], &[], &["notepad"], &[(r"notepad-plus-plus", r"notepad\+\+")], Some("Notepad++.Notepad++")),
    p("PuTTY", &["putty"], &[], &["simon", "tatham"], &[("putty", "putty")], Some("PuTTY.PuTTY")),
    p("WinSCP", &["winscp"], &[], &[], &[("winscp", "winscp")], Some("WinSCP.WinSCP")),
    p("FileZilla", &["filezilla"], &["server"], &[], &[("filezilla-project", "filezilla_client")], Some("TimKosse.FileZilla.Client")),
    p("Docker Desktop", &["docker", "desktop"], &[], &["docker"], &[("docker", "desktop")], Some("Docker.DockerDesktop")),
    p("Wireshark", &["wireshark"], &[], &[], &[("wireshark", "wireshark")], Some("WiresharkFoundation.Wireshark")),
    p("Nmap", &["nmap"], &[], &["nmap"], &[("nmap", "nmap")], Some("Insecure.Nmap")),
    p("Blender", &["blender"], &[], &["blender"], &[("blender", "blender")], Some("BlenderFoundation.Blender")),
    // Remote access and networking
    p(
        "TeamViewer",
        &["teamviewer"],
        &["meeting", "addin"],
        &["teamviewer"],
        &[("teamviewer", "teamviewer")],
        Some("TeamViewer.TeamViewer"),
    ),
    p("AnyDesk", &["anydesk"], &[], &[], &[("anydesk", "anydesk")], Some("AnyDesk.AnyDesk")),
    // Corporate VPN clients, checked against the NVD CPE dictionary on 2026-11-08.
    // Modules installed beside the client are other products.
    p(
        "Cisco Secure Client",
        &["cisco", "secure", "client"],
        &[
            "mobility",
            "diagnostics",
            "dart",
            "posture",
            "umbrella",
            "network",
            "visibility",
            "before",
            "management",
            "thousandeyes",
            "zero",
        ],
        &["cisco"],
        &[("cisco", "secure_client"), ("cisco", "anyconnect_secure_mobility_client")],
        None,
    ),
    p(
        "Cisco AnyConnect",
        &["cisco", "anyconnect"],
        &["diagnostics", "dart", "posture", "umbrella", "network", "web", "security", "before", "management"],
        &["cisco"],
        &[("cisco", "anyconnect_secure_mobility_client"), ("cisco", "secure_client")],
        None,
    ),
    p("FortiClient", &["forticlient"], &["ems", "sslvpn"], &["fortinet"], &[("fortinet", "forticlient")], None),
    p("Palo Alto GlobalProtect", &["globalprotect"], &[], &["palo", "alto"], &[("paloaltonetworks", "globalprotect")], None),
    p(
        "Ivanti Secure Access Client",
        &["ivanti", "secure", "access"],
        &["installer", "service", "setup"],
        &["ivanti"],
        &[("ivanti", "secure_access_client"), ("pulsesecure", "pulse_secure_desktop_client")],
        None,
    ),
    p(
        "Pulse Secure",
        &["pulse", "secure"],
        &["installer", "service", "setup", "host", "checker", "collaboration"],
        &["pulse"],
        &[("pulsesecure", "pulse_secure_desktop_client"), ("ivanti", "secure_access_client")],
        None,
    ),
    with_norm(
        p(
            "Citrix Workspace",
            &["citrix", "workspace"],
            &["usb", "dv", "hdx", "inside", "browser", "engine", "update", "updater", "auth", "manager", "online", "plugin"],
            &["citrix"],
            &[("citrix", "workspace"), ("citrix", "workspace_app")],
            Some("Citrix.Workspace"),
        ),
        Norm::YearMonth,
    ),
    p("OpenVPN Connect", &["openvpn", "connect"], &[], &[], &[("openvpn", "connect")], Some("OpenVPNTechnologies.OpenVPNConnect")),
    p("OpenVPN", &["openvpn"], &["connect", "gui"], &[], &[("openvpn", "openvpn")], Some("OpenVPNTechnologies.OpenVPN")),
    p("WireGuard", &["wireguard"], &[], &[], &[("wireguard", "wireguard")], Some("WireGuard.WireGuard")),
    // Passwords
    p("KeePass", &["keepass"], &["xc"], &[], &[("keepass", "keepass")], Some("DominikReichl.KeePass")),
    p("KeePassXC", &["keepassxc"], &[], &[], &[("keepassxc", "keepassxc")], Some("KeePassXCTeam.KeePassXC")),
    p("Bitwarden", &["bitwarden"], &[], &[], &[("bitwarden", "bitwarden")], Some("Bitwarden.Bitwarden")),
    // Virtualisation
    p(
        "Oracle VirtualBox",
        &["virtualbox"],
        &["guest", "additions", "extension"],
        &["oracle"],
        &[("oracle", "vm_virtualbox")],
        Some("Oracle.VirtualBox"),
    ),
    p("VMware Workstation", &["vmware", "workstation"], &["player"], &[], &[("vmware", "workstation")], Some("VMware.WorkstationPro")),
    p("VMware Player", &["vmware", "player"], &[], &[], &[("vmware", "workstation_player")], Some("VMware.WorkstationPlayer")),
    // Media and graphics
    p("VLC media player", &["vlc"], &[], &["videolan"], &[("videolan", "vlc_media_player")], Some("VideoLAN.VLC")),
    p("GIMP", &["gimp"], &[], &[], &[("gimp", "gimp")], Some("GIMP.GIMP")),
    p("Inkscape", &["inkscape"], &[], &[], &[("inkscape", "inkscape")], Some("Inkscape.Inkscape")),
    p("iTunes", &["itunes"], &[], &["apple"], &[("apple", "itunes")], Some("Apple.iTunes")),
    p("qBittorrent", &["qbittorrent"], &[], &[], &[("qbittorrent", "qbittorrent")], Some("qBittorrent.qBittorrent")),
    p("IrfanView", &["irfanview"], &["plugins"], &[], &[("irfanview", "irfanview")], Some("IrfanSkiljan.IrfanView")),
    p("Greenshot", &["greenshot"], &[], &[], &[("greenshot", "greenshot")], Some("Greenshot.Greenshot")),
    // Other common software
    p("Dropbox", &["dropbox"], &["plugin"], &["dropbox"], &[("dropbox", "dropbox")], Some("Dropbox.Dropbox")),
    p("Steam", &["steam"], &[], &["valve"], &[("valvesoftware", "steam_client")], Some("Valve.Steam")),
    p(
        "Internet Download Manager",
        &["internet", "download", "manager"],
        &[],
        &["tonec"],
        &[("tonec", "internet_download_manager")],
        Some("Tonec.InternetDownloadManager"),
    ),
    p("MongoDB Server", &["mongodb"], &["compass", "shell", "tools"], &["mongodb"], &[("mongodb", "mongodb")], None),
];

impl Product {
    pub fn matches_app(&self, app: &InstalledApp) -> bool {
        let name = tokens(&app.name);
        let publisher = tokens(app.publisher.as_deref().unwrap_or(""));
        self.name_words.iter().all(|w| name.iter().any(|t| t == w))
            && !self.exclude_words.iter().any(|w| name.iter().any(|t| t == w))
            && self.publisher_words.iter().all(|w| publisher.iter().any(|t| t == w))
    }

    /// `(ecosystem, name)` pairs for OSV matching, the CPE ones first.
    pub fn packages(&self) -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> =
            self.cpes.iter().map(|(v, p)| ("CPE".to_string(), format!("{v}:{}", p.replace('\\', "")))).collect();
        out.extend(self.osv.iter().map(|(e, n)| (e.to_string(), n.to_string())));
        out
    }

    /// The winget id with `{major}` / `{minor}` filled in from `version`.
    pub fn winget_id(&self, version: &str) -> Option<String> {
        let id = self.winget?;
        let parts: Vec<&str> = version.split('.').collect();
        let major = parts.first().copied().unwrap_or("");
        let minor = parts.get(1).copied().unwrap_or("");
        if (id.contains("{major}") && major.is_empty()) || (id.contains("{minor}") && minor.is_empty()) {
            return None;
        }
        Some(id.replace("{major}", major).replace("{minor}", minor))
    }
}

/// The first product an installed program is.
pub fn find(app: &InstalledApp) -> Option<&'static Product> {
    PRODUCTS.iter().find(|p| p.matches_app(app))
}

/// The advisory version for a registry version string, and the CPE update
/// field when the product uses one. `None` when there is no usable number.
pub fn normalise(norm: Norm, raw: &str) -> Option<(String, Option<String>)> {
    // "6.2.11 (52867)", "v3.0.21", "1.2.3-beta": keep the leading dotted number.
    let start = raw.find(|c: char| c.is_ascii_digit())?;
    let num: String = raw[start..].chars().take_while(|c| c.is_ascii_digit() || *c == '.').collect();
    let mut parts: Vec<u64> = num.split('.').filter(|s| !s.is_empty()).map(|s| s.parse().ok()).collect::<Option<_>>()?;
    if parts.is_empty() {
        return None;
    }
    let join = |p: &[u64]| p.iter().map(u64::to_string).collect::<Vec<_>>().join(".");
    match norm {
        Norm::AsIs => {
            // Keep leading zeros of a two-component version ("24.09"): use the text.
            let mut text: Vec<&str> = num.split('.').filter(|s| !s.is_empty()).collect();
            while text.len() > 2 && text.last().is_some_and(|s| s.chars().all(|c| c == '0')) {
                text.pop();
            }
            Some((text.join("."), None))
        }
        Norm::First(n) => {
            parts.truncate(n);
            Some((join(&parts), None))
        }
        Norm::Python => {
            if parts.len() >= 3 && parts[2] >= 1000 {
                parts[2] /= 1000;
            }
            parts.truncate(3);
            Some((join(&parts), None))
        }
        Norm::Java => {
            if parts[0] == 8 || (parts[0] == 1 && parts.get(1) == Some(&8)) {
                // 8.0.4310.11 -> update 431; 1.8.0_431 style has the update last.
                let update = if parts[0] == 8 { parts.get(2).map(|u| if *u >= 1000 { u / 10 } else { *u }) } else { parts.get(3).copied() };
                return Some(("1.8.0".into(), update.filter(|u| *u > 0).map(|u| format!("update_{u}"))));
            }
            parts.truncate(3);
            Some((join(&parts), None))
        }
        Norm::YearMonth => match parts.as_slice() {
            // Already the advisory form ("2405"), or an LTSR update ("2402.11").
            [year_month, ..] if *year_month >= 1000 => Some((join(&parts[..parts.len().min(2)]), None)),
            [year, month, ..] => Some((format!("{year:02}{month:02}"), None)),
            _ => None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(name: &str, version: &str, publisher: &str) -> InstalledApp {
        InstalledApp::new(name, Some(version), Some(publisher))
    }

    #[test]
    fn tricky_windows_versions() {
        let n = |norm, v| {
            normalise(norm, v).map(|(v, u)| match u {
                Some(u) => format!("{v}:{u}"),
                None => v,
            })
        };
        assert_eq!(n(Norm::AsIs, "24.09").as_deref(), Some("24.09"));
        assert_eq!(n(Norm::AsIs, "24.09.00.0").as_deref(), Some("24.09"));
        assert_eq!(n(Norm::AsIs, "0.81.0.0").as_deref(), Some("0.81"));
        assert_eq!(n(Norm::AsIs, "142.0.7444.175").as_deref(), Some("142.0.7444.175"));
        assert_eq!(n(Norm::AsIs, "6.2.11 (52867)").as_deref(), Some("6.2.11"));
        assert_eq!(n(Norm::AsIs, "v3.0.21").as_deref(), Some("3.0.21"));
        assert_eq!(n(Norm::AsIs, "4.0.2_0229").as_deref(), Some("4.0.2"));
        assert_eq!(n(Norm::AsIs, "25.001.20531").as_deref(), Some("25.001.20531"));
        assert_eq!(n(Norm::AsIs, "1.00.0000").as_deref(), Some("1.00"));
        assert_eq!(n(Norm::AsIs, "unknown"), None);
        assert_eq!(n(Norm::AsIs, ""), None);
        assert_eq!(n(Norm::Python, "3.10.6150.0").as_deref(), Some("3.10.6"));
        assert_eq!(n(Norm::Python, "3.12.10150.0").as_deref(), Some("3.12.10"));
        assert_eq!(n(Norm::Python, "3.13.0").as_deref(), Some("3.13.0"));
        assert_eq!(n(Norm::First(3), "6.0.36.34214").as_deref(), Some("6.0.36"));
        assert_eq!(n(Norm::First(3), "2.47.0.2").as_deref(), Some("2.47.0"));
        assert_eq!(n(Norm::First(3), "25.0.4.7").as_deref(), Some("25.0.4"));
        assert_eq!(n(Norm::Java, "8.0.4310.11").as_deref(), Some("1.8.0:update_431"));
        assert_eq!(n(Norm::Java, "8.0.2020.8").as_deref(), Some("1.8.0:update_202"));
        assert_eq!(n(Norm::Java, "17.0.12.0").as_deref(), Some("17.0.12"));
        assert_eq!(n(Norm::YearMonth, "24.5.0.131").as_deref(), Some("2405"));
        assert_eq!(n(Norm::YearMonth, "26.10.0.31").as_deref(), Some("2610"));
        assert_eq!(n(Norm::YearMonth, "2402.11").as_deref(), Some("2402.11"));
    }

    #[test]
    fn recognises_programs() {
        let name = |a: &InstalledApp| find(a).map(|p| p.name);
        assert_eq!(name(&app("Python 3.10.6 (64-bit)", "3.10.6150.0", "Python Software Foundation")), Some("Python"));
        assert_eq!(name(&app("Python Launcher", "3.12.6150.0", "Python Software Foundation")), None);
        assert_eq!(name(&app("PuTTY release 0.81 (64-bit)", "0.81.0.0", "Simon Tatham")), Some("PuTTY"));
        assert_eq!(
            name(&app("Microsoft .NET Runtime - 6.0.36 (x64)", "6.0.36.34214", "Microsoft Corporation")),
            Some("Microsoft .NET Runtime")
        );
        assert_eq!(name(&app("Microsoft .NET SDK 8.0.427 (x64)", "8.4.2726.52306", "Microsoft Corporation")), None);
        assert_eq!(name(&app("Microsoft Visual Studio Code (User)", "1.145.0", "Microsoft Corporation")), Some("Visual Studio Code"));
        assert_eq!(name(&app("Microsoft Visual Studio Code Insiders (User)", "1.100.0", "Microsoft Corporation")), None);
        assert_eq!(name(&app("Git", "2.47.1", "The Git Development Community")), Some("Git"));
        assert_eq!(name(&app("GitHub CLI", "2.76.2", "GitHub, Inc.")), None);
        assert_eq!(name(&app("GitHub Desktop", "3.4.9", "GitHub, Inc.")), None);
        assert_eq!(name(&app("Node.js", "24.18.0", "Node.js Foundation")), Some("Node.js"));
        assert_eq!(name(&app("Mozilla Firefox ESR (x64 en-US)", "128.5.0", "Mozilla")), Some("Mozilla Firefox ESR"));
        assert_eq!(name(&app("Mozilla Firefox (x64 en-US)", "132.0.1", "Mozilla")), Some("Mozilla Firefox"));
        assert_eq!(name(&app("Java 8 Update 431 (64-bit)", "8.0.4310.11", "Oracle Corporation")), Some("Oracle Java"));
        assert_eq!(name(&app("Java(TM) SE Development Kit 17.0.12 (64-bit)", "17.0.12.0", "Oracle Corporation")), Some("Oracle JDK"));
        assert_eq!(
            name(&app("Eclipse Temurin JDK with Hotspot 25.0.4+7 (x64)", "25.0.4.7", "Eclipse Adoptium")),
            Some("Eclipse Temurin (OpenJDK)")
        );
        assert_eq!(name(&app("Adobe Acrobat Reader (64-bit)", "25.001.20531", "Adobe")), Some("Adobe Acrobat Reader"));
        assert_eq!(name(&app("Zoom Workplace (64-bit)", "6.2.11 (52867)", "Zoom Video Communications, Inc.")), Some("Zoom"));
        assert_eq!(name(&app("Zoom Outlook Plugin", "6.0", "Zoom Video Communications, Inc.")), None);
    }

    #[test]
    fn recognises_vpn_clients_and_not_their_modules() {
        let name = |n: &str, publisher: &str| find(&app(n, "5.1.2.42", publisher)).map(|p| p.name);
        let cisco = "Cisco Systems, Inc.";
        assert_eq!(name("Cisco Secure Client - AnyConnect VPN", cisco), Some("Cisco Secure Client"));
        assert_eq!(name("Cisco AnyConnect Secure Mobility Client", cisco), Some("Cisco AnyConnect"));
        assert_eq!(name("Cisco Secure Client - Diagnostics and Reporting Tool", cisco), None);
        assert_eq!(name("Cisco AnyConnect Network Access Manager", cisco), None);
        assert_eq!(name("Cisco AnyConnect Posture Module", cisco), None);
        assert_eq!(name("FortiClient VPN", "Fortinet Technologies Inc"), Some("FortiClient"));
        assert_eq!(name("FortiClient", "Fortinet Technologies Inc"), Some("FortiClient"));
        assert_eq!(name("GlobalProtect", "Palo Alto Networks"), Some("Palo Alto GlobalProtect"));
        assert_eq!(name("Ivanti Secure Access Client", "Ivanti, Inc."), Some("Ivanti Secure Access Client"));
        assert_eq!(name("Pulse Secure", "Pulse Secure, LLC."), Some("Pulse Secure"));
        assert_eq!(name("Pulse Secure Installer Service", "Pulse Secure, LLC."), None);
        assert_eq!(name("Citrix Workspace 2405", "Citrix Systems, Inc."), Some("Citrix Workspace"));
        assert_eq!(name("Citrix Workspace(USB)", "Citrix Systems, Inc."), None);
        assert_eq!(name("Citrix Workspace Browser", "Citrix Systems, Inc."), None);
    }

    #[test]
    fn winget_ids_take_the_version() {
        let py = PRODUCTS.iter().find(|p| p.name == "Python").unwrap();
        assert_eq!(py.winget_id("3.10.6").as_deref(), Some("Python.Python.3.10"));
        let net = PRODUCTS.iter().find(|p| p.name == "Microsoft .NET Runtime").unwrap();
        assert_eq!(net.winget_id("6.0.36").as_deref(), Some("Microsoft.DotNet.Runtime.6"));
        let zip = PRODUCTS.iter().find(|p| p.name == "7-Zip").unwrap();
        assert_eq!(zip.winget_id("24.09").as_deref(), Some("7zip.7zip"));
        assert_eq!(zip.packages()[0], ("CPE".to_string(), "7-zip:7-zip".to_string()));
        let npp = PRODUCTS.iter().find(|p| p.name == "Notepad++").unwrap();
        assert_eq!(npp.packages()[0].1, "notepad-plus-plus:notepad++");
    }

    #[test]
    fn table_is_large_and_well_formed() {
        assert!(PRODUCTS.len() >= 50, "{}", PRODUCTS.len());
        for p in PRODUCTS {
            assert!(!p.cpes.is_empty() && !p.name_words.is_empty(), "{}", p.name);
            for (v, prod) in p.cpes {
                assert!(!v.contains(':') && !prod.contains(':'), "{}", p.name);
            }
        }
    }
}
