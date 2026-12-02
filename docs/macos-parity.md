# macOS parity with the Windows and Linux waves

> **Mac release coverage.** Version 1.0.2 removes the pilot notices after live
> installation, retained-data reinstallation, agent-only installation, signed
> HTTPS upgrade and real installer rollback passed on Apple Silicon. The
> universal package also contains Intel binaries, tested through Rosetta; physical
> Intel and fresh-OS installation remain unverified. Public builds still require
> the project's release approval (`KHANDAQ_MACOS_D5=approved`). Supporting
> validation records are retained internally.

Real-Mac validation resumed on 2026-11-16. The scanner
worker and its Seatbelt restrictions now have live tests under a normal user.
Root service recovery, EICAR file/archive scans, quarantine and restore also
pass live tests. Full Disk Access was verified after the owner's approval,
and the owner confirmed notification delivery. The app's guidance and settings
links still need visual inspection.
The internal arm64 debug app and full installer now pass real Developer ID
signing, Apple notarization, ticket validation and Gatekeeper assessment.
The agent-only installer also passes signing, notarization and Gatekeeper.
Production signing still requires the release trust keys and offline key
custody. Hardened-runtime scanner copies pass the live worker integration
test with Seatbelt active. The full and agent-only package payloads and
checksum output are covered by local validation.

What the three Windows/Linux waves added, and where macOS stands after the
parity work on branch `claude/adoring-gagarin-b6745d` (November 2026). Every
row comes from reading the code, not from the plan. Status words:

- **done**: implemented and unit-tested; for macOS, compiled for
  `aarch64-apple-darwin` (whole workspace, `clippy --all-targets -D warnings`),
  with an `x86_64-apple-darwin` workspace/all-targets cross-check on 2026-11-17,
  but **not run on a Mac** unless the row says so;
- **partial**: works with a stated gap;
- **missing**: not there;
- **n/a**: the platform has no equivalent, with the reason.

The last section lists exactly what needs a real Mac to verify.

## Wave 1: remedies, fixes, updates, notifications

| Capability | Windows | Linux | macOS | Files |
|---|---|---|---|---|
| Structured remedies (tier, text, Open/Command/Fix steps) | done | done (shares the Windows table, picked by evidence) | done: own table, picked by platform because macOS checks share ids with Windows ones; every macOS check covered (`every_macos_check_has_a_remedy`) | `khandaq-core/src/remedies.rs`, `remedies_macos.rs`, `khandaq-agent/src/registry.rs` |
| Allow-listed opener | done: `ms-settings:`, `windowsdefender://`, consoles | done: GNOME tools | done: `x-apple.systempreferences:` panes (FileVault, Firewall, Privacy & Security, Full Disk Access, Software Update, Sharing, Login Items, Lock Screen, Users, Network, Wi-Fi, Bluetooth, Time Machine, Apple ID) through `/usr/bin/open` from a fixed table; no restarts (the agent restarts) | `khandaq-app/src/opener.rs` (`MAC_TABLE`) |
| Commands in remedies | done (PowerShell/cmd, language-independent ids) | done (`sh`) | done: `fdesetup`, `socketfilterfw`, `softwareupdate`, `spctl`, `csrutil` (read-only), `defaults`, `launchctl`, `systemsetup`, `pwpolicy`, `tmutil`; account names only when plain | `remedies_macos.rs` |
| Single-setting fixes with rollback (SettingStore) | done: registry, services, firewall, Defender, … | done: sysctl | done: `MacPreference` (defaults), `MacFirewall` (socketfilterfw global/stealth/block-all), new `MacGatekeeper` (spctl) and `MacService` (launchctl disable+bootout, undo enable+bootstrap); every write read back | `khandaq-core/src/expert/profiles.rs`, `khandaq-agent/src/profiles.rs` (`imp`, `mac_parse`) |
| macOS settings catalogue | n/a | n/a | done: firewall, stealth, block-all (Strict), Gatekeeper, guest account, SMB guest access, update check/download/install, Security Responses, XProtect data, App Store updates; Remote Login, Screen Sharing, File Sharing, Remote Apple Events (judged: never "Fix all safe") | `profiles.rs` |
| Fix all safe | done | done | done (same filter: batchable, no compat note, no guard, platform family) | `khandaq-agent/src/fixes.rs` |
| Screen lock / password delay fix | done (policy) | guided (gsettings) | **guided, not a fix**: `sysadminctl -screenLock` needs the user's own password and the setting is per user; remedy opens Lock Screen | `remedies_macos.rs` |
| FileVault | BitLocker guided | LUKS manual | guided wizard = System Settings' own FileVault pane, which offers iCloud or a written recovery key and confirms it; **never Auto**; an in-app wizard was not built because `fdesetup enable` needs a user's password, which the app must not handle | `remedies_macos.rs`, `rem.os.encryption.root_volume.mac` |
| SIP / signed system volume | n/a | n/a | manual: `csrutil` read-only; changes only in Recovery | `remedies_macos.rs` |
| OS updates plan/apply | done: WUA COM | done: apt | done: `softwareupdate --list` (labels, language-independent), install per label with `--no-scan` through the shared runner (tree kill, deadline), never `--restart`; major upgrades listed but kept out of plans | `khandaq-patch/src/softwareupdate.rs`, `actions.rs` |
| App updates | done: winget (+ per-user helper) | done: snap and Flatpak (system installation; masked refs left out; listed from flatpak's cached summaries, the remote asked once if none is cached; per-user `flatpak --user` installs not touched). Apps from apt repositories (Chrome, VS Code, …) update with the system's apt updates | done: Homebrew (`brew outdated --json=v2`, pinned left out) and Mac App Store via `mas` when installed, run as the console user (`sudo -n -H -u`), tool only from its fixed path owned by that user or root | `khandaq-patch/src/brew.rs` |
| Per-user update helper | done | n/a | n/a: Homebrew and mas run from the agent as the console user | `khandaq-app/src/user_updates.rs` |
| Patching lock, async plan/apply, policy | done | done | done (shared code; macOS sources added to the pending list and the Updates screen) | `khandaq-agent/src/updates.rs`, `ui/js/screens/updates.js` |
| Restart orchestration | done | done | done: `/sbin/shutdown -r +N` to schedule, `killall shutdown` to cancel (BSD shutdown has no `-c`); "restart pending" comes from updates the agent installed (macOS keeps no flag) | `khandaq-agent/src/updates.rs` |
| On battery (update policy, scans, gentle mode) | done | done | done: `pmset -g ps` | `khandaq-core/src/platform.rs` (`parse_pmset_source`), `khandaq-patch/src/policy.rs`, `khandaq-av/src/schedule.rs`, `khandaq-agent/src/power.rs` |
| Notifications | done: WinRT toasts, AUMID | done: D-Bus (khandaq-tray) | done: UNUserNotificationCenter under bundle id `org.alkhandaq.app` when run from the bundle (asks once), notify-rust otherwise; level and quiet hours honoured. **Fixed**: the macOS app did not compile (`alerts.rs` used an old `notify::decide`) | `khandaq-app/src/alerts.rs` |
| Silent-agent alert | done | done | done: every poll goes through `notify::Silence` | `alerts.rs`, `khandaq-app/src/main.rs` |
| Tray / menu bar, Dock | done | done: khandaq-tray publishes a StatusNotifierItem with the Windows tray's menu (open app, score and counts, Scan now, Open last report, About, Quit) over zbus; shown by Ubuntu's AppIndicator extension, KDE, Xfce and others, notifications only where no host runs. The app leaves the tray to khandaq-tray when it is installed | done before this work: template menu-bar icon, Dock hidden (Accessory policy) | `khandaq-app/src/tray.rs`, `main.rs` |
| Window frame | custom frameless | native | native title bar with traffic lights, kept on purpose: the overlay style would need UI padding that cannot be checked without a Mac | `khandaq-app/src/main.rs` |
| Sound, motion, scan progress | UI | UI | UI (shared web front end) | `khandaq-app/ui` |

## Wave 2: antivirus, CI, posture checks

| Capability | Windows | Linux | macOS | Files |
|---|---|---|---|---|
| Real-time watch | done | done (inotify) | done (FSEvents through `notify`); folders now include `/Applications` and `~/Applications` besides Downloads, Desktop, Launch Agents/Daemons, `/private/tmp` | `khandaq-av/src/realtime.rs`, `locations.rs` |
| Block before run | Defender | done: fanotify | **missing**: needs an EndpointSecurity client with Apple's entitlement; deferred | `khandaq-av/src/fanotify.rs` |
| Download marking | done: Zone.Identifier | partial: `user.xdg.origin.url` (written by Chrome, Chromium, `wget --xattr`, `curl --xattr`) with a web or FTP address counts as zone 3; Firefox and most mail and chat apps write no mark | done: `com.apple.quarantine` xattr counts as zone 3 | `khandaq-av/src/motw.rs` |
| Known-good signer skip | done: Authenticode | missing | done: Mach-O files via `codesign --verify --strict`, signer from `codesign -d`; Apple platform code = OS vendor; Developer IDs trusted by subject or team id. Notarization is not checked here (Gatekeeper does on first open) | `khandaq-av/src/trust.rs`, `engine.rs` |
| XProtect status | n/a | n/a | done before this work (`os.hardening.xprotect`); its remedy now offers `mac.config_data` | `khandaq-os/src/macos/hardening.rs` |
| Scan worker sandbox | done: AppContainer + job | done: namespaces, nobody, seccomp | done: started as nobody, no core dumps or file writes, then a deny-by-default Seatbelt profile via `sandbox_init` (no network, exec, fork, Mach services); the worker binary is now shipped (it was not, so the agent parsed files itself as root). Limits: no parent-death signal (worker exits on stdin EOF); `sandbox_init` is deprecated API | `khandaq-av/src/worker/sandbox.rs`, `worker/mod.rs`, `packaging/build-macos.sh`, `khandaq-agent/src/main.rs` |
| Removable drives | done | done | done: `/Volumes` minus the startup disk | `locations.rs` |
| Persistence input to auto-response | done | done | done: launchd agents/daemons (plutil) and `/usr/lib/cron/tabs` (was reading systemd/XDG paths) | `khandaq-av/src/persist.rs` |
| Scheduled scans, exclusions, archives, quarantine | done | done | done (shared code; quarantine uses `renameatx_np`) | `khandaq-av` |
| Antivirus settings, IOC updates and EICAR self-test actions | done | done | done: targets added explicitly after runtime testing found them excluded by the legacy Windows/Linux target set; all three actions appear in the installed signed agent, and its EICAR self-test catches the fixture in memory and on disk and cleans up | `settings.rs`, `ioc.rs`, `selftest.rs`, `khandaq-agent/src/registry.rs` |
| Second engine | Defender | clamd | n/a: no system engine to call (XProtect has no scan API) | `khandaq-av/src/clamav.rs` |
| CI | configured | configured (+ systemd job) | `macos-latest` is in the build/test/clippy matrix; local suites and installed-service checks pass; hosted jobs are blocked by the organisation's billing restriction | `.github/workflows/ci.yml`, dated validation report |
| DB migrations, CLI parity | done | done | done (shared) | `khandaq-agent/src/db.rs`, `khandaq-cli` |
| Diagnostics | done | done | done: `launchctl print`, the daemon plist and BSD `stat -f` (was systemctl and GNU stat) | `khandaq-agent/src/diag.rs` |
| Gentle scheduling | done: EcoQoS | done: nice/ioprio | partial: battery-aware; no priority lowering (`setpriority`/`taskpolicy` not wired) | `khandaq-agent/src/power.rs` |
| Identity checks | done | done | done: screen lock, auto-login, guest, admins (before), password length policy (`pwpolicy`, new) | `khandaq-os/src/macos/accounts.rs`, `hardening.rs`, `identity.rs` |
| Persistence checks with signer | done | done | done: launchd jobs (before), cron and third-party periodic, shell start-up files (Linux parsers), authorization plug-ins with code signer (new id `os.persistence.auth_plugins`). Login items (BTM database) not read: `sfltool dumpbtm` output is undocumented | `macos/persistence.rs`, `macos/startup.rs` |
| Home basics | done | done | done: Time Machine as `os.backup.recent` (`tmutil`), Find My Mac as `os.device.find_my_device` (NVRAM token); router checks are shared network code | `macos/home.rs` |
| Translatable summaries | done | done | done: macOS evaluators carry `sum.*` keys; all 31 refreshed OS/network/hardware checks emitted summary keys, and translation-key coverage tests pass. Native wording review remains pending | `ui/i18n/*.json` |

## Wave 3: self-update, enterprise, hardening

| Capability | Windows | Linux | macOS | Files |
|---|---|---|---|---|
| Signed self-update install | done: MSI/Inno | done: apt/rpm | done: package kind `pkg` (Installer receipt), platform `macos-universal`, `installer -pkg … -target /` for N and the N-1 rollback; helper started in its own session so launchd's stop of the agent does not kill it; heartbeat health check shared | `khandaq-agent/src/selfupdate/mod.rs`, `install.rs`, `khandaq-update/src/lib.rs` |
| Package signature | Authenticode | signed manifest | `pkgutil --check-signature`: trusted Developer ID Installer from the configured publisher (subject or team id); unsigned only in dev builds | `selfupdate/mod.rs` (`parse_pkg_signature`) |
| Content channel | done | done | done (shared) | `selfupdate/feeds.rs` |
| Policy overlay | registry + ADMX | `/etc/khandaq/policy.d` | done: `policy.d` plus an MDM configuration profile (`/Library/Managed Preferences/org.alkhandaq.agent.plist`, read with plutil) laid over it key by key; precedence policy > agent.toml > app > defaults as elsewhere; example `.mobileconfig` | `khandaq-core/src/managed.rs`, `packaging/macos/org.alkhandaq.agent.mobileconfig` |
| SIEM | Event Log + syslog | network syslog | done: unified log through `syslog(3)` (`[event_log] enabled`), plus network syslog | `khandaq-agent/src/siem/unified.rs` |
| Signed reports, frameworks, score trend | done | done | done (shared); new id mapped | `khandaq-report`, `khandaq-core/src/frameworks.rs` |
| Agent-only install | MSI `ADDLOCAL=Agent` | `--no-app` | done: `build-macos.sh --agent-only` → `Al-Khandaq-Agent-<ver>.pkg` (`org.alkhandaq.agent.pkg`); postinstall/uninstall handle both ids | `packaging/build-macos.sh`, `packaging/macos/scripts/postinstall`, `uninstall.sh` |
| Tamper-evident audit chain | DPAPI key | 0600 root file | done (shared 0600 root file; no Keychain) | `khandaq-agent/src/audit.rs` |
| Self-integrity | manifest + signature + ACL | manifest + ownership | done: the package now installs `khandaq-binaries.sha256` (signed with `KHANDAQ_SUMS_KEY` when set) in `/usr/local/libexec/al-khandaq`, where selfcheck looks; plus `codesign --verify` of the agent itself | `khandaq-agent/src/selfcheck.rs`, `build-macos.sh` |
| Service hardening | service ACL | systemd sandboxing | partial: launchd has no ProtectSystem equivalent; plist now sets Umask 027, fixed PATH and working directory, throttle, exit timeout, children in the job's process group | `khandaq-agent/src/launchd.rs` |
| IPC peer credentials, per-user filtering | done | done | done before this work: `getpeereid`, group lists | `khandaq-agent/src/acl.rs`, `ipc/unix.rs` |
| Single instance | done | done | done; `alkhandaq:` links arrive as Apple Events and are not handled yet | `khandaq-app/src/unixshell.rs` |
| Elevation helper | UAC | pkexec | done before this work: osascript + root-owned helper | `khandaq-app/src/elevate.rs` |

## Deferred, with reasons

- **Block before run (EndpointSecurity)**: needs Apple's
  `com.apple.developer.endpoint-security.client` entitlement, a signed
  system extension and a Mac to develop on.
- **In-app FileVault wizard**: would need the user's password for
  `fdesetup`; System Settings' own pane does the escrow choice safely.
- **Screen lock as a fix**: per user and password-protected by macOS.
- **Login items (BTM)**: no documented, stable reader.
- **Priority lowering for gentle mode** and **`alkhandaq:` deep links**:
  small, but untestable here.

## What needs a real Mac to verify

The list below tracks the original validation requirements. See the dated
validation report above for completed checks and their limits; items without
recorded results remain unverified.

1. Every `x-apple.systempreferences:` pane opens the right page on macOS 13,
   14, 15 and 26 (older pane ids redirect differently by release).
2. Fixes and their undo, read back: firewall and stealth, Gatekeeper on and
   back off (macOS 15 may refuse `--master-disable`, which should leave the
   run undoable), guest and SMB guest access, update preferences, and each
   sharing service through `launchctl disable/bootout` and
   `enable/bootstrap`. Check `launchctl print-disabled system` output format.
3. `softwareupdate --list` on a Mac with pending updates; an install of a
   non-OS item; an OS update on Apple silicon (expected to fail with the
   "administrator's password" message); restart scheduling and
   `killall shutdown` cancelling it.
4. Homebrew and mas listing and one upgrade, run as the console user from
   the root agent (`sudo -n -H -u`), on Apple silicon and Intel paths.
5. The scan worker: starts as nobody, `sandbox_init` succeeds with the
   profile (YARA-X's compiled code needs `dynamic-code-generation`), scans
   EICAR and archives, and cannot open a socket or a file for writing.
6. Quarantine attribute read on a Safari download; `codesign` signer on
   Apple and Developer ID binaries; trusted-publisher skip.
7. Notifications from the installed app: permission prompt once, alerts
   shown as Al-Khandaq; fallback when run as a bare binary.
8. Self-update end to end with a signed, notarized `.pkg`: helper survives
   the agent restart, heartbeat check, N-1 rollback with `installer`.
9. An MDM-installed `.mobileconfig` lands in Managed Preferences and locks
   the controls; plutil JSON conversion of that plist.
10. Unified log lines visible with `log show --predicate 'process == "khandaq-agent"'`.
11. `build-macos.sh` and `--agent-only` build and install; the integrity
    manifest verifies; `codesign --verify` of the installed agent.
12. The new checks against real output: `tmutil destinationinfo`/`latestbackup`
    (with and without Full Disk Access), `nvram -p` with Find My on,
    `pwpolicy -getaccountpolicies`, authorization plug-ins.
13. The `macos-latest` CI job itself: tests guarded by `cfg(unix)` that were
    written on Linux may still assume Linux paths.
