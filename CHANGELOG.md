# Changelog

What changed in Al-Khandaq, written for the people who use it. Newest first.
Versions follow [semantic versioning](https://semver.org/).

## Unreleased

- Windows: a suspicious file that disappears before Microsoft Defender gives its
  second opinion is no longer raised to malicious. Defender's scan ends with the
  same code for a threat and for a scan that failed, so only a threat it names
  counts now.
- Security fixes in libraries: zbus 5.19.2 and 6.10.0 and zvariant 5.15.2, which
  the Linux tray icon and notifications use, fix RUSTSEC-2026-0740 and -0741.

## 1.2.0

- After Al-Khandaq updates itself, the new version is what you see. On Linux
  the app and tray kept running the old version until the next sign-in, and
  approving a fix failed as if the password prompt had been declined; both now
  restart themselves. On Windows the tray icon and its notifications were gone
  until the next sign-in; the service now starts the tray again for everyone
  signed in.
- Linux shows Linux fixes. Problems that Windows and Linux share (firewall,
  updates, Secure Boot, TPM, Wi-Fi, listening programs, certificates and about
  40 more) showed PowerShell commands, Windows settings and even Fix buttons
  that only work on Windows. Linux now has its own list of fixes, with commands
  such as `ufw`, `apt` and `nmcli`, and nothing from the Windows one can appear
  there.
- macOS: start-up items whose program sits in a folder with a space in its name,
  such as the Google, Microsoft and Dropbox updaters, are no longer reported as
  missing, and entries that start nothing are left out.
- Found while testing 1.2.0: Linux no longer says that no package provides
  `fusermount3` and other set-ID programs dpkg lists under `/bin`; the Yama fix
  is offered only where the kernel has Yama; "Install updates" no longer promises
  an undo; and the plan for one change describes it in plain words. Windows setup
  said that a restart would be required, which was never true. Upgrading by hand
  from 1.1.0 or older still says it once, because the old version's own uninstaller
  does; it is safe to continue. Upgrades from 1.2.0 on list the open Al-Khandaq
  programs instead; "Ignore" continues, and setup closes them itself. The bundled
  abuse.ch lists are from 29 December, so a new install no longer starts with
  "Detection content is over 30 days old".

- Findings checked against a real personal PC, and corrected. Signed-out service
  and sandbox accounts no longer raise "profiles not checked" (they are named in
  the details). A PC no organisation manages no longer gets LAPS, AppLocker or
  Constrained Language Mode advice; Smart App Control is suggested there
  instead, as an optional step. File sharing ports that Windows Firewall blocks,
  Hyper-V's internal switches, SYSTEM in `docker-users`, Gradle and Kotlin build
  daemons, one MCP server per AI session, `<your key>` placeholders and 50 GB or
  more of free space are not problems. An extension that only talks to its own
  installed program is no longer called "very broad". Batch files in a path with
  spaces are found. The BlackLotus revocation is Low and says it cannot be
  undone. Two passes were wrong: Windows Hello counted accounts without a PIN,
  and a Wi-Fi connection Windows would not describe was shown as "not
  connected".

- "Changed" now means something changed, and says what: the task, service,
  start-up entry, certificate, DNS server, hosts name or administrator that was
  added, removed or altered. An app update, another order, a count, a VPN coming
  and going, or a program updating itself raises nothing. DNS servers another
  network hands out are a note, not a possible intrusion; ones typed in by hand
  still count. A new start-up item is now reported even while its check already
  has another problem.
- Scheduled tasks that Windows deletes and makes again under a new random name are
  no longer reported as removed and new. A task that runs a Windows component now
  names it, so another one in its place is reported.
- Al-Khandaq no longer warns about its own database while it is kept at its size
  limit, only when it grows well past it.
- "New problems" counts only problems that were not there before: another
  number or wording of a known one is not new, and a check that starts failing is
  no longer counted twice. A notification's number equals the list it opens.
- A file sharing port that stays a problem now names the firewall rule that
  opens it. Rules for this PC's own loopback address, "Block all incoming
  connections", Store apps' rules on newer Windows versions, and Windows' own
  Wi-Fi Direct and Network Discovery rules are understood.

- Ransomware protection no longer mistakes a browser updating its Safe
  Browsing lists, or an app its web cache, for ransomware (it could freeze and
  close Chrome), and no longer blames a program for a file another one had open before it.
- Word's own recovery shortcuts ("report.docx.lnk") and npm modules called
  "index.doc.js" are no longer quarantined as disguised programs.
- A signed program that only looks like ransomware is now frozen until you
  decide, instead of being closed. One notification opens the question in
  Protection: "Let it continue", for as long as it runs now, or "Stop it". An
  administrator approves the answer, so no other program can give it. Clear
  signs (a canary file touched, backups deleted, files renamed in bulk),
  unsigned programs and script hosts are still stopped at once. If Al-Khandaq
  itself is stopped or updated meanwhile, it closes the frozen program first.
  Windows and macOS only: programs on Linux carry no publisher's signature.
- When Windows' Controlled folder access keeps Al-Khandaq out of Documents or
  Pictures, the app now says so and offers to allow it, with your approval and
  an undo. Windows shows one notice instead of one at every start.
- AI agent alerts: a search by name that only passes a credential folder, and
  a build of a program called "notify", no longer raise one.

- New look for the whole app. A side rail holds Scan now, the
  sections, the score with the last scan's time, and a light and dark switch.
  Home draws the computer as four lines (network, software, operating system,
  hardware) with a trench for each problem: press one to see what is behind it
  and how to fix it, or type in the find box ("/" goes there). The light behind
  every page follows the verdict. During a full scan the lines show only the
  agent's real progress. Problems shows the climb to a safe score and which
  fix gives how many points, Protection shows today as one line of events, and
  Settings is one page with a search box. Notices sit above the page instead
  of covering it, and first run follows its scan live.

- Machine health at start and while running: `os.health.startup` (boot time
  as Windows' boot performance events or `systemd-analyze` measured it, and
  start-up items that delayed boot, run a missing program, are unsigned or
  belong to no package, each with the one-item, undoable "Turn off" fix, which
  now also sets an automatic Windows service to manual and refuses security
  software), `os.health.memory` (commit charge and page file, pressure stall
  information and swap, macOS memory pressure), `os.health.leftovers`
  (orphaned dev servers and MCP servers, the same MCP server running several
  times, runaway memory or CPU; report only) and `os.health.footprint`
  (Al-Khandaq's own memory, CPU and store sizes against their limits).
  Antivirus scan logs, which were never removed, now keep the newest 20 and at
  most 512 MB; the new `[retention] quarantine_mb` (2048) is reported, never
  enforced by deleting.

- Machine health: drive wear and errors from each drive's own counters (NVMe
  health log, ATA SMART, the system's own verdict), TRIM for SSDs, the power
  plan on mains power, processor slow-downs from heat or power limits, browser
  extensions, profiles and cache per user, Windows Search indexing of
  `node_modules`, `target` and `.git`, and Microsoft Defender's average load on
  development machines. Only what was measured is reported. Three approved,
  undoable fixes on Windows: turn TRIM back on, switch a power-saving plan to
  Windows' own Balanced plan, and keep one developer folder out of the Search
  index. Defender gets advice only: no exclusions, ever.

- Every other reader of users' folders now lists and probes through handles as
  well, never through a junction or symbolic link: AI tools, skills, rules and
  models, browser profiles and extensions, Safe Browsing (whose `Preferences`
  file is now read only as its owner's own file), developer tools, SSH keys,
  Startup folders, File History, remote-access logs, and the antivirus's scan,
  browser download and canary folders. A linked folder there is skipped rather
  than followed, and a browser download folder on a network share is no longer
  scanned. Profiles whose folder or `AppData` is a junction (moved to another
  drive) are reported as "not checked (reached through a link)" by the per-user
  checks instead of passing. Canary files and the Startup-item rename are now
  written through handles as well.

- Security fix in a library: Wasmtime 48.0.12, which the YARA-X scanner uses,
  fixes RUSTSEC-2026-0691, -0692 and -0693.

## 1.1.0

- Self-protection against a normal user (and so an AI agent running as one):
  muted alerts and a stopped tray are recorded in the service's signed audit
  trail and shown as `agent.self.alerts` (with the program that muted them when
  behaviour protection saw it); a full-screen report now holds a scheduled scan
  back for at most 1 day (was 7), and each postponement is recorded; History
  shows per-user update runs as self-reported, not approved; release builds
  never let a same-account client change an unelevated agent. On Windows,
  users' files read through `safe::userfile` and the storage walkers are opened
  name by name through handles, so a junction or symbolic link partway along
  those paths is never followed.

- Safe, undoable fixes for AI agent findings, always shown first and approved:
  turn an agent's approval or sandbox bypass back off in the tool's own
  settings file, remove an MCP server you pick, bind the OpenClaw gateway back
  to this computer, and on Windows keep Ollama on this computer only. Only that
  setting changes (comments and layout stay); Undo puts the file back exactly
  and is offered for 30 days, also after a write that failed part-way.
  A new "My AI agent did something" view (on the "I think I've been hacked"
  page and `khandaq agent-triage`) shows what AI agents were seen doing this
  week, which agent transcripts and credential files changed (names and times
  only), and what to do next, including which keys to rotate.
- AI security for organisations: a managed policy (`[ai]`; Group Policy
  "Approved AI tools", "Approved MCP servers", "Severity of unapproved AI
  tools") lists the AI tools and MCP servers people may use, and the new check
  `sw.ai.approved` reports the others with the severity the policy sets,
  without blocking anything. The fleet protocol and console gain an AI
  inventory ("which AI tools run where") that carries names, versions and
  counts only, never paths, user names, settings or secrets, ready for when
  agents report to the fleet. Every AI check, the `sw.ai.changes` monitor, the
  decoys and the AI-agent behaviour rules now map to MITRE ATLAS and the OWASP
  Top 10 for LLM and Agentic Applications 2026 (`khandaq list --frameworks`),
  and the user and admin guides have an AI agents section.
- Storage reports on Windows, Linux and macOS, read-only (Al-Khandaq deletes
  nothing): `os.storage.ai` shows what AI agents keep per user (transcripts,
  logs, local models, leftover agent worktrees) and points to each tool's own
  retention setting, such as Claude Code's `cleanupPeriodDays`; `os.storage.dev`
  finds big package caches, Docker build data and old Rust `target` and
  `node_modules` folders, counting hard links once, with each tool's own clean
  command; `os.storage.dumps` reports crash dumps and the hibernation file,
  which hold passwords and keys from memory, as more serious on an unencrypted drive.
- Behaviour protection now knows when an AI agent (Claude Code, Codex, Copilot
  CLI, Gemini/Antigravity, OpenCode, Aider, Goose, Qwen Code, OpenClaw...) is
  behind a process: new rules report agents reading SSH keys, cloud or browser
  credentials, adding startup entries, turning off Defender, running downloaded
  scripts or trying to stop Al-Khandaq, and other detections under an agent are
  raised and name it. Agents are reported, never blocked. Optional decoy
  credentials (a fake AWS key and `.env`, off by default, removed again when
  switched off) report any program that reads them, and a new monitor
  (`sw.ai.changes`) tells you when an AI tool, an MCP server, a turned-off
  agent safety setting or a tunnel appears.
- Three more AI agent checks on Windows, Linux and macOS: `sw.ai.rules` finds
  invisible or direction-changing characters (bidi controls, tag characters,
  zero-width characters) that can hide instructions in `CLAUDE.md`,
  `AGENTS.md`, `.cursorrules`, Copilot and other agent rules files and skills,
  and says how many and on which lines, never the hidden text; `sw.ai.extensions`
  lists AI extensions in VS Code and the editors built on it and flags ones
  installed from a file or from publishers removed as malware; `sw.ai.models`
  counts model files and reads pickle-based ones, without loading them, for
  imports that would run code when a program opens them.
- New AI network checks on Windows, Linux and macOS (`net.ai.servers`,
  `net.ai.openclaw`, `net.ai.env`, `net.ai.tunnels`): local AI servers such as
  Ollama, LM Studio, Jupyter, ComfyUI or an MCP server that other devices can
  reach (higher when they have no login); OpenClaw older than the fix for
  CVE-2026-25253 or with its gateway open beyond this computer; AI API address
  variables set for the whole machine or an account that send traffic to
  another server (variable and host only); and tunnels such as ngrok or
  cloudflared that an AI agent started. bore, zrok and the dev tunnels command
  line are now recognised as remote-access tunnels too. Everything is read-only.
- New developer and browser checks on Windows, Linux and macOS: Git saving
  passwords in a plain file (`credential.helper store`) and whether other
  accounts can read that file (`sw.dev.git_credentials`); pip told to use an
  extra package index (dependency confusion) or plain http, host only
  (`sw.dev.pip_index`); the Docker daemon taking commands over TCP without
  client certificates, from its settings, Docker Desktop's "expose daemon"
  switch and port 2375 (`net.docker.tcp`); who can control Docker Desktop on
  Windows and macOS (`os.identity.docker_access`); and how many sites each
  browser profile lets send notifications, with a warning for spam-looking
  ones (`sw.browser.notifications`). Firefox extensions now come from every
  profile `profiles.ini` lists and unsigned or side-loaded add-ons get a
  warning. Users' browser and config files are read without following links
  and only when they belong to that user. Everything is read-only.
- New checks for AI coding agents on Windows, Linux and macOS (`sw.ai.tools`,
  `sw.ai.config`, `sw.ai.mcp`, `sw.ai.skills`): which agents, harnesses and
  local model runners are installed for each user (Claude Code, Codex, Grok
  Build and old Cursor folders, Copilot, Antigravity and old Gemini CLI
  folders, OpenCode, Aider, Cline, Roo, Kilo, Goose, Qwen Code, Kiro (formerly Amazon Q),
  Windsurf, OpenClaw, Ollama, LM Studio); settings that switch off approvals or
  the sandbox or allow every shell command; hooks that run from temporary
  folders or download things; API addresses that point away from the vendor;
  MCP servers that download an unpinned package each start, run from a
  temporary folder, use plain http, run tools without asking or carry a secret
  in the settings file (named, never shown); and loose skills that carry
  scripts. Project files are read only when they belong to the user whose
  config lists them and are reached without links. The list of tools and paths is a data file, so it can be updated
  without new code. Everything is read-only.
- New cryptography checks. SSH: the server's ciphers, key exchanges, MACs and
  host key signatures (CBC, 3DES, arcfour, diffie-hellman-group1, MD5, ssh-dss
  fail; SHA-1 key exchange and ssh-rsa are a low warning), with a note when
  post-quantum key exchange is offered; users' SSH keys on every system (DSA,
  RSA under 2048 bits, private keys readable by other users), from public key
  files and `authorized_keys` only. Windows: TLS 1.3 turned off, .NET
  Framework strong cryptography turned off, Kerberos still allowing DES or RC4,
  the BitLocker cipher (AES-CBC or drive hardware encryption) and whether a
  laptop's BitLocker asks for a start-up PIN.
- The background programs now show the Al-Khandaq logo. On Windows the agent
  service, the `khandaq` command, the tray and the scan worker carry the icon,
  so Task Manager, Explorer and file Properties no longer show a blank program. On
  macOS 13 and later the agent and the login item appear as Al-Khandaq, with
  the app's icon, in System Settings > Login Items.

- Fix for developers: ransomware protection no longer mistakes a build for
  encryption. In 1.0.4, compiling Rust (and other compiled languages) could
  freeze the build and quarantine `rustc.exe` out of the toolchain. Compiler
  and linker output written in place (`.rlib`, `.rmeta`, `.o`, `.obj`, `.pdb`,
  `.a`, `.lib`, `.ilk`) and Cargo's `target/` build folders are no longer
  counted. Archives such as `.zip` and `.gz` still count, so ransomware that
  packs your files in place is still caught. If 1.0.4 quarantined `rustc.exe`
  or another toolchain file, update first, then restore it from quarantine
  (Protection, "Quarantine and detections", Restore) or reinstall the
  toolchain (`rustup toolchain uninstall <version>`, then
  `rustup toolchain install <version>`).
- A program you allowed, or excluded by path or SHA-256, is now left alone by
  every ransomware response (freeze, stop and quarantine), including one that
  was already detected.
- New storage health checks on Windows, Linux and macOS: low free space on the
  system drive (under 10 GB or 10%, when operating system and antivirus
  definition updates start to fail), whether the operating system's own
  automatic cleanup is on (Windows Storage Sense; on Linux the tmpfiles cleaner
  timer and the journal's size limit), and how much space temporary files,
  update downloads, crash dumps and package caches take. On Windows, one click
  turns on Storage Sense for a user, and it can be undone. Al-Khandaq never
  deletes files itself: everything else is advice to run the system's own
  cleanup.
- Windows and Linux: the tray icon is now the Al-Khandaq symbol with a
  small state badge (at risk ▲, critical ●, offline ○), so the state no
  longer rests on colour alone.
- Security fixes in libraries: Wasmtime 48.0.11 (used by the YARA-X scanner)
  for 14 RustSec advisories (RUSTSEC-2026-0633 to -0643 and -0646 to -0648),
  and serde_json 1.0.157 for RUSTSEC-2026-0649 and RUSTSEC-2026-0650.
- Library upgrades: windows 0.101, notify 9, toml 1.1, yaml-rust2 0.13,
  cfb 0.16, rcgen 0.14, axum-server 0.9, base64 0.23, sha2 0.11, and minor
  updates to Tauri, rustls, ureq, clap, sysinfo and others. serde moves off
  the yanked 1.0.229 and ecdsa off the yanked 0.17.0.

## 1.0.4

- Linux: automatic updates install the desktop app (`khandaq-desktop`) together
  with the agent in one apt transaction and roll both back together. Before,
  apt removed the app because it needs the agent of its own version. Machines
  where an earlier version's update removed the app get it back at the first
  update check. Agent-only installations are unchanged; an update that has no
  matching app package is held instead of removing the app. The app comes back
  about two minutes after the upgrade, not at the next regular update check.
- Linux: an automatic update keeps an edited `/etc/khandaq/agent.toml` (the new
  default is saved as `agent.toml.dpkg-dist`) instead of failing at dpkg's
  prompt and leaving the packages half-installed. A failed apt run is repaired
  by reinstalling the previous version.

## 1.0.3

The first open-source binary release.

- Replace the newly yanked pin-project-lite 0.2.17 with 0.2.19 in both
  locked workspaces; regenerate the third-party notices.
- Update the app, CLI and guides to describe GPLv3 personal and commercial use
  instead of the old personal-use wording. Existing guide anchors remain valid.
- Ship GPLv3 and a source-availability notice with every endpoint installer,
  including agent-only macOS packages and Linux RPMs.
- Windows: preserve Win32 directory-creation error kinds so the data-folder
  race protection retries when another process creates the name first.
- Fix the Windows installer validation test to use the installed CLI in `bin/`.
- Windows service removal waits for a pending stop instead of sending a second
  rejected stop command, and reports a timeout before deleting a running service.
- The Windows service acknowledges a stop as StopPending before its cleanup,
  so SCM and subsequent uninstall commands can observe shutdown in progress.
- Remove the uninstalling user's Windows toast/protocol registrations and the
  product's Event Log registry key. Remove an empty systemd propagation directory
  left behind on Ubuntu 22.04; preserve non-empty directories.

- The endpoint and shared first-party code are now GPL-3.0-only; the fleet server
  is AGPL-3.0-only. Contributions use DCO sign-offs, with equal project authority
  for the two founding maintainers. Earlier packages retain their original terms.
- Updated YARA-X, Wasmtime, URL, cookie and RSA dependencies to compatible patched versions identified
  by the pre-publication advisory review. These source changes take effect for
  installed users only when a new package is built, signed and released.
- Detection rules are stored encoded on disk and decoded only in memory.
  Microsoft Defender quarantined the plain rule text of the content bundle as
  malware, which silently emptied the rule set and made Windows upgrades fail.
  A bundle damaged this way is now downloaded again instead of waiting for the
  next one.
- Offline content bundles (`.kqbundle`) and update mirrors now hold the
  detection rules encoded too, so the antivirus on the computer or share that
  keeps them has nothing to quarantine. Importing such a bundle or using such a
  mirror needs this version; for older agents, build the bundle or mirror with
  `--legacy-plain`. Automatic online updates work for every version as before.
- Windows setup no longer fails when the antivirus blocks a file in the data
  folder, and a failed upgrade now rolls back to the previous version instead
  of leaving Al-Khandaq uninstalled.

## 1.0.2 — 2026-11-19

- The Mac app and installer drop the experimental pilot notices after live
  installation, retained-data reinstallation, agent-only installation, signed
  HTTPS upgrade and real installer rollback validation on Apple Silicon.
- The compiled update address uses `downloads.al-khandaq.com`, matching the live
  signed release and detection-content channels. The initial signed content
  bundle provides 2,160 rules plus KEV, EPSS and LOLDrivers data.
- The universal package includes Apple Silicon and Intel binaries. Intel scanner
  and CLI tests use Rosetta; physical Intel hardware and fresh-OS installation
  remain unverified. See the Mac coverage documentation for platform limitations.

## 1.0.0 — 2026-11-19

Everything since release candidate 1 (`v1.0.0-rc.1`, 2026-11-03).

### Free for personal use, fixes included

- Al-Khandaq is now completely free for personal and home use, **including every fix**. No key,
  account or payment is needed. (Release candidate 1 still required a key for fixes.)
- Keys are now only for organisation features: signed compliance reports today; the fleet console,
  central policy and update mirror tool later. A key is still checked on the computer, with nothing
  sent to us.
- The licence card says "Free for personal use" and has a Donate button. Keys from rc.1 keep
  working and unlock the organisation features for their period.

### Al-Khandaq updates itself, safely

- New versions and detection content arrive through a signed update channel. Every manifest,
  release and content bundle is checked against our keys; a timestamp role stops an attacker from
  replaying an old update; keys can be rotated with an offline recovery key; the publisher of the
  installer is pinned.
- The app's **Update Al-Khandaq** card shows what is available and warns when updates are stale.
  Administrators can install tonight, cancel, or switch self-update off or to "ask first".
- Offline and air-gapped networks: import a release (`.kqrelease`) or a content bundle
  (`.kqbundle`), or point the agent at your own mirror.
- Detection content can be rolled back to the previous bundle.

### Privacy: every connection is a choice

- One list of every place Al-Khandaq can connect to, what each receives and how to turn it off. It
  is in **Settings → Privacy** and in [docs/privacy-connections.md](docs/privacy-connections.md),
  and a test fails if the code connects anywhere not listed.
- Nothing that sends data about your computer is on by default. Now off until you allow it: NVD,
  FIRST EPSS, OSV.dev (Ubuntu package checks), CIRCL hashlookup, Pwned Passwords, the breached
  account check and abuse.ch lists.
- Vulnerability data now ships in the signed content bundle, so most checks need no other service.
- All web connections use HTTPS only; the documented SOCKS5 proxy works.
- Optional breach check in Settings (off by default).

### Easier to use

- **First run in three steps**: what will be checked, whether to look up known problems online,
  and your result.
- **Simple mode**: fewer, plainer words, a score explanation, and a glossary for security terms.
  Settings are grouped.
- **Start protection** when the service is not running, instead of a dead end; no placeholder text
  and no white flash on start-up.
- The screen redraws without losing your place, focus or what you were typing.
- Motion and feedback: clear progress for long work, "Copied" confirmations, gentle exits, a calm
  moment when your computer becomes safe. **Settings → Motion → Reduce** turns all motion off.
- Sound cues have a volume control and a "Play a sample" button; the critical alert is softer.
- Accessibility: stronger contrast for lines and secondary text in both themes, a "skip to content"
  link, page landmarks, text at least 12 px and click targets at least 24 px. See
  [docs/accessibility.md](docs/accessibility.md).
- A fix that worked folds away from the list; fixes follow the finding's real state.
- Overview lines say what the problem is; checks that could not run say why.

### Languages

- Every finding, check title, piece of advice and date is now translated into Pashto and Dari,
  including Linux and macOS findings and plurals. Native Pashto and Dari speakers have reviewed
  and corrected the translations.

### Malware scanning (second opinion)

- Called "malware scanning (second opinion)" everywhere: it works next to your computer's own
  antivirus, not instead of it.
- New and better rules for password stealers, LSASS credential theft, persistence and ransomware
  precursors, measured by a new detection test harness on Windows and Ubuntu.
- **Behaviour protection**: Sigma rules and ransomware heuristics on live process and file events
  (ETW on Windows, optional Sysmon; Linux and macOS sources).
- Scanned files are parsed in a sandboxed worker process. If it cannot start, files are reported as
  not scanned instead of being opened by the service.
- Fewer false positives: Al-Khandaq no longer quarantines itself; installer stubs are not
  keyloggers; coin-miner and download-cradle rules are stricter; no duplicate rows.
- Rule packs: YARA Forge pinned to the 20261108 release; share-alike and unspecified-licence rule
  sets stay off by default.
- On Linux, files downloaded from the web are treated like Windows "downloaded from the internet"
  files.
- Real-time scanning is paced and no longer re-hashes files every minute; moved folders are
  covered.

### Checks and fixes

- Known flaws in installed Windows programs, ranked by known exploitation (CISA KEV), likelihood
  (EPSS) and severity, using offline data first.
- Vulnerable drivers (LOLDrivers), with reversible actions.
- New Windows and Ubuntu checks for identity, persistence, legacy protocols, Defender, and home
  basics (password manager, restore points, Find My Device; OneDrive sync is not a backup).
- Router check: UPnP on your router (read-only, local network).
- Framework mappings added for CIS Controls v8 IG1, NIST CSF 2.0, ISO 27001:2022 and Cyber
  Essentials.
- **Fix all safe**, per-update selection, Retry and the command to run by hand when a plan fails,
  and a clear outcome for every approval.
- Undo is more robust: changes are read back, restored exactly, and interrupted runs are detected.
- Start-up items and drivers get reversible actions.
- One problem count everywhere, Critical first; the score counts updates once, ignores test files
  and treats a removed threat fairly.
- Scans keep the last good answer when winget or a lookup fails.

### Linux

- A tray icon (StatusNotifierItem) with the same menu as on Windows.
- Flatpak apps and runtimes are updated beside snaps.
- Uninstall is complete and safe; install and uninstall are tested in CI on Ubuntu 22.04 and 24.04.

### macOS

- macOS 11 Big Sur and later is supported, on Apple silicon and Intel Macs, with one universal
  installer signed with an Apple Developer ID and notarised by Apple.
- Posture checks, malware scanning with a live file watch, alerts, fixes and a menu-bar app, tested
  on real Macs.
- A separate agent-only package for managed Macs.

### For administrators and organisations

- Organisation policy from Group Policy (ADMX template), Intune or `/etc/khandaq/policy.d`.
- Alerts to the Windows Event Log, syslog (RFC 5424) and signed webhooks, queued and retried.
- Compliance evidence report (PDF, HTML, CSV) with score history and drift; signing it needs an
  organisation key.
- A tamper-evident audit trail, signed regularly, plus self-integrity and service permission checks.
- `khandaq` CLI: agent commands with `--json`, report formats, `diff` and `--wait`.
- **Collect diagnostics** in Settings and `khandaq diag`, with secrets removed.
- MSI features (Agent, Tray, App) and a silent-install matrix; the app can run as administrator
  beside a normal copy.
- Retention settings for history, events and the audit log.

### Security hardening

- The service identifies callers by token after reading their request, rate-limits what standard
  users may ask for, records who planned every change, and audits refusals.
- Linux system tools are run by absolute path; the agent's file system stays read-only under
  systemd.
- A crafted CAB file no longer crashes the unpacker; every parser of untrusted input is fuzzed in CI.
- Release builds require update keys; third-party licence notices are generated from the
  dependency tree.

### Known limitations

- Not yet tested with a screen reader.
- The Windows installer is not yet code-signed; signing is on its way. The macOS installer is
  signed and notarised.
- The fleet console is a preview.

## 1.0.0-rc.1 — 2026-11-03

First release candidate, for a pilot on clean installs. See
[docs/release-notes-1.0.0-rc.1.md](docs/release-notes-1.0.0-rc.1.md).
</content>
