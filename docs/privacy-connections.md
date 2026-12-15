# Every connection Al-Khandaq makes

<!-- Generated from crates/khandaq-core/src/privacy/connections.rs. Do not edit by hand:
     change the registry, then run `KHANDAQ_BLESS=1 cargo test -p khandaq-core --test connections`. -->

Al-Khandaq sends no telemetry and no crash reports. These are all the places it connects to.
The app lists them too, with what is on for this computer (Settings, Privacy).

The rule: a download that reveals only your IP address and the app's version may be on by default, and is listed here. Anything that sends data about your computer (program lists, file hashes, email addresses) stays off until you or your administrator turn it on.

## Summary

| Service | Address | Sends data about this computer | On by default |
|---|---|---|---|
| [Al-Khandaq update server](#updates) | downloads.al-khandaq.com | No | Yes |
| [CISA Known Exploited Vulnerabilities](#kev) | www.cisa.gov | No | Yes |
| [LOLDrivers](#loldrivers) | www.loldrivers.io | No | Yes |
| [YARA Forge rule pack (GitHub)](#yara-forge) | api.github.com, github.com, objects.githubusercontent.com, release-assets.githubusercontent.com | No | Yes |
| [Your router (UPnP)](#upnp) | 239.255.255.250:1900 (SSDP, local network), your router's own address | No | Yes |
| [Your DNS server](#dns) | the DNS server this computer uses | No | Yes |
| [Windows Update (or your WSUS)](#windows-update) | Microsoft's Windows Update servers, or your organisation's WSUS | No | Yes |
| [winget sources](#winget) | the sources winget is configured with (by default Microsoft's) | No | Yes |
| [Ubuntu and macOS update servers](#system-updates) | the apt, snap and Flatpak sources (such as Flathub) configured on Ubuntu, Apple's software update servers on macOS | No | Yes |
| [NVD (National Vulnerability Database)](#nvd) | services.nvd.nist.gov | Yes | No |
| [FIRST EPSS](#epss) | api.first.org | Yes | No |
| [OSV.dev](#osv) | api.osv.dev | Yes | No |
| [CIRCL hashlookup](#hashlookup) | hashlookup.circl.lu | Yes | No |
| [Have I Been Pwned: Pwned Passwords](#pwned-passwords) | api.pwnedpasswords.com | Yes | No |
| [Have I Been Pwned: breached accounts](#hibp-account) | haveibeenpwned.com | Yes | No |
| [abuse.ch SSL Blacklist and Feodo Tracker](#abuse-ch) | sslbl.abuse.ch, feodotracker.abuse.ch | No | No |
| [Your webhook](#webhook) | set by your administrator | Yes | No |
| [Your syslog or SIEM server](#syslog) | set by your administrator | Yes | No |

## On by default

<a id="updates"></a>
### Al-Khandaq update server

- **Address:** downloads.al-khandaq.com
- **Run by:** Akhund Baba, the publisher of Al-Khandaq
- **Why:** Checks for new versions of Al-Khandaq and downloads the signed content bundle: detection rules, threat lists and vulnerability data, so most checks need no other service.
- **What it receives:** Your IP address, the app's version (in the User-Agent) and the update channel name. No installation id and nothing about this computer.
- **How often:** Every 6 hours by default.
- **Switch:** Its own setting
- **Turn it on or off:** agent.toml: [update] enabled = false stops it; content = false stops only the content bundle; url points it at your own mirror.
- **Platforms:** Windows, Linux, macOS
- **Used by:** `agent.update`, `agent.content`

<a id="kev"></a>
### CISA Known Exploited Vulnerabilities

- **Address:** www.cisa.gov
- **Run by:** CISA (United States)
- **Why:** Downloads the public list of vulnerabilities attackers are using now, to raise the severity of those flaws.
- **What it receives:** Your IP address and the app's version (in the User-Agent).
- **How often:** At most once a day, and not while the content bundle's copy is less than a day old.
- **Switch:** Always, when its feature runs
- **Turn it on or off:** No switch. With the content bundle installed it is rarely needed.
- **Platforms:** Windows, Linux, macOS
- **Used by:** `sw.vuln.kev`, `sw.vuln.apps`, `sw.vuln.osv`

<a id="loldrivers"></a>
### LOLDrivers

- **Address:** www.loldrivers.io
- **Run by:** The LOLDrivers project (magicsword-io)
- **Why:** Downloads the public list of vulnerable and malicious Windows drivers.
- **What it receives:** Your IP address and the app's version (in the User-Agent).
- **How often:** At most once a week, and not while the content bundle carries the list.
- **Switch:** Always, when its feature runs
- **Turn it on or off:** No switch. With the content bundle installed it is rarely needed.
- **Platforms:** Windows
- **Used by:** `sw.drivers.vulnerable`

<a id="yara-forge"></a>
### YARA Forge rule pack (GitHub)

- **Address:** api.github.com, github.com, objects.githubusercontent.com, release-assets.githubusercontent.com
- **Run by:** GitHub (Microsoft), hosting the YARA Forge project
- **Why:** Downloads the pinned malware scanning rule pack when no rule pack and no content bundle is installed yet.
- **What it receives:** Your IP address and the app's version (in the User-Agent).
- **How often:** Once, on a computer with no rules yet; again only when an administrator runs Update malware scanning rules.
- **Switch:** Its own setting
- **Turn it on or off:** Malware scanning settings: auto_install_rules = false.
- **Platforms:** Windows, Linux, macOS
- **Used by:** `av.rules.update`, `agent.content`

<a id="upnp"></a>
### Your router (UPnP)

- **Address:** 239.255.255.250:1900 (SSDP, local network), your router's own address
- **Run by:** Your router, on your local network
- **Why:** Asks the router whether UPnP is on and which ports it has opened to the internet.
- **What it receives:** A standard UPnP discovery message and port-mapping queries. Nothing leaves your local network.
- **How often:** With each network scan.
- **Switch:** Always, when its feature runs
- **Turn it on or off:** No switch.
- **Platforms:** Windows, Linux, macOS
- **Used by:** `net.router.upnp`

<a id="dns"></a>
### Your DNS server

- **Address:** the DNS server this computer uses
- **Run by:** Whoever runs your DNS (usually your router or internet provider)
- **Why:** Looks up again the addresses of remote-access services this computer has already contacted, to tell which app is connected.
- **What it receives:** Names already in this computer's DNS cache. Usually answered from that cache without leaving the computer.
- **How often:** With each remote-access check.
- **Switch:** Always, when its feature runs
- **Turn it on or off:** No switch.
- **Platforms:** Windows
- **Used by:** `sw.remote.installed`, `sw.remote.started`

## Through the operating system's own updaters

<a id="windows-update"></a>
### Windows Update (or your WSUS)

- **Address:** Microsoft's Windows Update servers, or your organisation's WSUS
- **Run by:** Microsoft, or your organisation
- **Why:** Asks Windows to refresh its list of pending updates, so the update check is quick and current.
- **What it receives:** What Windows Update itself sends; Al-Khandaq adds nothing.
- **How often:** Every 6 hours, never on a metered connection.
- **Switch:** The operating system's own updater
- **Turn it on or off:** Windows Update policy controls it.
- **Platforms:** Windows
- **Used by:** `os.update.refresh`, `os.update.pending`

<a id="winget"></a>
### winget sources

- **Address:** the sources winget is configured with (by default Microsoft's)
- **Run by:** Microsoft, or the sources you added to winget
- **Why:** Asks winget which installed programs have updates, and installs them when someone approves.
- **What it receives:** What winget itself sends; Al-Khandaq adds nothing.
- **How often:** With each scan, and when updates are installed.
- **Switch:** The operating system's own updater
- **Turn it on or off:** winget's own settings control it.
- **Platforms:** Windows
- **Used by:** `sw.winget.upgrades`, `sw.package.upgrade`

<a id="system-updates"></a>
### Ubuntu and macOS update servers

- **Address:** the apt, snap and Flatpak sources (such as Flathub) configured on Ubuntu, Apple's software update servers on macOS
- **Run by:** Canonical, Flathub, Apple, or your mirrors
- **Why:** Lists pending system updates (macOS) and plans and installs updates someone approved (apt, snap, Flatpak, softwareupdate).
- **What it receives:** What apt, snap, Flatpak or softwareupdate themselves send; Al-Khandaq adds nothing.
- **How often:** With each scan on macOS; on Ubuntu only when updates are planned or installed.
- **Switch:** The operating system's own updater
- **Turn it on or off:** The system's own update settings control it.
- **Platforms:** Linux, macOS
- **Used by:** `os.update.pending`, `sw.package.upgrade`

## Off until you turn it on

<a id="nvd"></a>
### NVD (National Vulnerability Database)

- **Address:** services.nvd.nist.gov
- **Run by:** NIST (United States)
- **Why:** Looks up known flaws in your programs when the content bundle's vulnerability data is missing or older than two weeks.
- **What it receives:** The names and versions of installed programs Al-Khandaq recognises, your IP address, and your NVD API key if you set one.
- **How often:** With each scan; each answer is reused for a day.
- **Switch:** Send my program list (Settings, Privacy)
- **Turn it on or off:** Settings, Privacy: Send my program list (agent.toml: [privacy] nvd_lookups).
- **Platforms:** Windows
- **Used by:** `sw.vuln.apps`

<a id="epss"></a>
### FIRST EPSS

- **Address:** api.first.org
- **Run by:** FIRST (an international body of security teams)
- **Why:** Gets the likelihood that each flaw found in your programs will be exploited, to rank them.
- **What it receives:** The CVE numbers found for your programs, and your IP address.
- **How often:** With each scan, for numbers the content bundle does not have; each answer is reused for a day.
- **Switch:** Send my program list (Settings, Privacy)
- **Turn it on or off:** Settings, Privacy: Send my program list (agent.toml: [privacy] nvd_lookups).
- **Platforms:** Windows
- **Used by:** `sw.vuln.apps`

<a id="osv"></a>
### OSV.dev

- **Address:** api.osv.dev
- **Run by:** Google, for the Open Source Vulnerabilities project
- **Why:** Looks up known flaws in installed Ubuntu packages when the content bundle has no current Ubuntu vulnerability data.
- **What it receives:** The name and version of every installed Ubuntu package (kernel packages excepted), the Ubuntu release and whether it uses Ubuntu Pro or FIPS, and your IP address.
- **How often:** Every 6 hours; each answer is reused for a day.
- **Switch:** Send my program list (Settings, Privacy)
- **Turn it on or off:** Settings, Privacy: Send my program list (agent.toml: [privacy] nvd_lookups).
- **Platforms:** Linux (Ubuntu)
- **Used by:** `sw.vuln.osv`

<a id="hashlookup"></a>
### CIRCL hashlookup

- **Address:** hashlookup.circl.lu
- **Run by:** CIRCL (Luxembourg)
- **Why:** Asks whether a file that malware scanning finds mildly suspicious is a known, legitimate file (NSRL), to avoid false alarms.
- **What it receives:** The SHA-256 hash of that file, and your IP address.
- **How often:** Only for files that malware scanning flags at its lowest level.
- **Switch:** Its own setting
- **Turn it on or off:** Malware scanning settings: known_good_online = true.
- **Platforms:** Windows, Linux, macOS
- **Used by:** `av.scan`

<a id="pwned-passwords"></a>
### Have I Been Pwned: Pwned Passwords

- **Address:** api.pwnedpasswords.com
- **Run by:** Have I Been Pwned (Troy Hunt)
- **Why:** Tells you whether a password you type has appeared in a data breach.
- **What it receives:** The first 5 characters of the password's SHA-1 hash, never the password, and your IP address.
- **How often:** Only when you check a password.
- **Switch:** Only when a person starts it
- **Turn it on or off:** Only runs when you use the breach check in the app.
- **Platforms:** Windows, Linux, macOS
- **Used by:** `breach.password`

<a id="hibp-account"></a>
### Have I Been Pwned: breached accounts

- **Address:** haveibeenpwned.com
- **Run by:** Have I Been Pwned (Troy Hunt)
- **Why:** Tells you whether an email address you type appears in known data breaches.
- **What it receives:** The email address you type, your own HIBP API key, and your IP address.
- **How often:** Only when you check an address.
- **Switch:** Only when a person starts it
- **Turn it on or off:** Only offered when you enter your own HIBP API key.
- **Platforms:** Windows, Linux, macOS
- **Used by:** `breach.account`

<a id="abuse-ch"></a>
### abuse.ch SSL Blacklist and Feodo Tracker

- **Address:** sslbl.abuse.ch, feodotracker.abuse.ch
- **Run by:** abuse.ch (Switzerland)
- **Why:** Downloads fresh copies of two public lists of malicious certificates and command-and-control servers. Copies ship with the app.
- **What it receives:** Your IP address and the app's version (in the User-Agent).
- **How often:** Only when an administrator runs Update known-bad lists.
- **Switch:** Only when a person starts it
- **Turn it on or off:** Only runs as the Update known-bad lists action.
- **Platforms:** Windows, Linux, macOS
- **Used by:** `av.iocs.update`

<a id="webhook"></a>
### Your webhook

- **Address:** Set by your administrator
- **Run by:** Whoever runs the address the administrator set
- **Why:** Sends alerts to a chat or ticket system.
- **What it receives:** Findings and events as exports show them (names hidden when Hide names is on).
- **How often:** When something worth an alert happens.
- **Switch:** Only where an administrator sets it up
- **Turn it on or off:** agent.toml: [webhook] url.
- **Platforms:** Windows, Linux, macOS
- **Used by:** `agent.webhook`

<a id="syslog"></a>
### Your syslog or SIEM server

- **Address:** Set by your administrator
- **Run by:** Whoever runs the server the administrator set
- **Why:** Sends security events to a central log.
- **What it receives:** Events and findings as exports show them (names hidden when Hide names is on), with this computer's name unless that is hidden too.
- **How often:** As events happen.
- **Switch:** Only where an administrator sets it up
- **Turn it on or off:** agent.toml: [syslog] server.
- **Platforms:** Windows, Linux, macOS
- **Used by:** `agent.siem`

## Not listed

- Links you click in the app open in your browser; that is your browser's connection, not Al-Khandaq's.
- The fleet console for organisations is a separate product and is not covered here; the agent does not connect to it yet. When it does, an upload's AI tool inventory holds names, versions, ports, setting names and counts only, never paths, user names, settings files or secrets (admin guide section 12.3).
- A proxy set in agent.toml ([network] proxy) carries the connections above; it sees the same as your network does.
