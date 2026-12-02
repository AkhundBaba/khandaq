# macOS support plan

> **Mac release.** The owner approved stable-release preparation after live
> installation, retained-data removal/reinstallation, agent-only installation,
> signed HTTPS upgrade and real installer rollback passed on Apple Silicon with
> macOS 27.2.1. Version 1.0.2 removes the pilot notices. Protection coverage and
> remaining platform limitations are documented in [macos-parity.md](macos-parity.md).

Packages contain Apple Silicon and Intel binaries. Intel scanner and CLI tests
use Rosetta; physical Intel hardware and a fresh macOS installation have not been
validated. The release decision and supporting validation are retained internally.
> What works and what needs checking: [macos-parity.md](macos-parity.md).

Validation resumed on an Apple Silicon Mac on 2026-11-16. Public coverage and
remaining limitations are summarised in [macos-parity.md](macos-parity.md).
The historical tests below do not verify the newer parity work.

## Developer ID signing and notarization

`packaging/build-macos.sh --debug` produces the internal ad hoc-signed app
and unsigned installer. The builder also supports Developer ID signing with
these environment variables.

| Variable | Value |
|---|---|
| `KHANDAQ_MACOS_APP_IDENTITY` | Developer ID Application certificate name or identity hash |
| `KHANDAQ_MACOS_INSTALLER_IDENTITY` | Developer ID Installer certificate name or identity hash |
| `KHANDAQ_MACOS_NOTARY_PROFILE` | A `notarytool` keychain profile name |
| `KHANDAQ_SUMS_KEY` | Release-file signing key, when signing the integrity manifest and checksum list on the signing machine |

Configure the notarization profile interactively with
`xcrun notarytool store-credentials khandaq-notary`. Credentials stay in the
keychain. The build script passes the profile name to Apple’s tool.
macOS may request keychain approval for `codesign` and `productbuild` while
they use the signing identities. Allow each request when prompted. A delayed
approval can expire the signing timestamp, so the helper retries that
specific failure once with a fresh timestamp. Persistent failures stop the
build. A notarization wait that reaches 30 minutes continues waiting on the
same Apple submission until processing completes.

The application and installer identities are configured together. Public
builds (`KHANDAQ_RELEASE_BUILD=1`) require both identities, the notarization
profile, the release profile and the existing Mac release decision. The
release trust keys must also be configured before building production code.

The builder signs the app with hardened runtime, notarizes a ZIP of it and
staples its ticket before putting it in the installer. The agent, scanner
worker, CLI and approval helper receive their own code signatures. The
agent, worker and CLI receive the scanner entitlement for unsigned executable
memory because the pinned Wasmtime 48 allocator publishes generated code
using `mmap` and `mprotect`. The app and approval helper use the default
hardened-runtime protections. A live test of separately ad hoc-signed,
hardened-runtime scanner copies passes with Seatbelt confinement active.

The final package receives a Developer ID Installer signature and its own
accepted notarization ticket. Checksums are computed after stapling.
`SHA256SUMS-macos.txt` covers the full package, and
`SHA256SUMS-macos-agent.txt` covers the agent-only package. When
`KHANDAQ_SUMS_KEY` is provided, both the embedded binary integrity manifest
and the relevant checksum list receive Ed25519 signatures. Successful Apple
submission records are saved alongside the package. A rejected submission
stops packaging and prints its submission record for diagnosis.

### Offline release-file signing

After configuring the production keys, Developer ID identities and notary
profile, run `packaging/build-macos.sh --prepare-signing`. For an approved
public Mac release, set `KHANDAQ_RELEASE_BUILD=1` and
`KHANDAQ_MACOS_D5=approved` for both preparation and resumption. This exports a
versioned signing kit in `dist/` containing the staged payload, installer
scripts, metadata, the binary integrity manifest and `signing-kit.json`.
The latter records file hashes, permissions and the expected CLI symlink.

Copy these two files to the offline signing machine, preserving their names,
and sign them with the release-file key.

```sh
khandaq-licence sign-file --key /offline/release-files.key signing-kit.json
khandaq-licence sign-file --key /offline/release-files.key khandaq-binaries.sha256
```

Return `signing-kit.json.sig` to the kit root and
`khandaq-binaries.sha256.sig` to the kit's
`root/usr/local/libexec/al-khandaq/` directory. Resume on the packaging Mac
with `packaging/build-macos.sh --signing-kit /absolute/path/to/the/kit`.
Use matching `--debug` or `--agent-only` options for an internal or agent-only
kit. The builder verifies both signatures against
`packaging/keys/release-files.pub`, checks all recorded files and permissions,
and verifies the configured Developer ID identity. Code signatures retain
their staged bytes. The installer is then signed and notarized, and its
final checksum file can be sent offline for its own signature.

The handoff passed a local integration test with a disposable Ed25519 key
and an isolated packager. On 2026-11-17 the internal arm64 debug app and full
installer also passed real Developer ID signing, Apple notarization,
ticket stapling and Gatekeeper assessment. Production validation still
requires the configured release trust keys and actual offline signing
custody. Keep the production key under the custody procedure in
[release-runbook.md](release-runbook.md).

Apple documents the signing, runtime and submission requirements in
[notarization guidance](https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution)
and the [unsigned executable memory entitlement](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.security.cs.allow-unsigned-executable-memory).

## Implementation history

Status as of 2026-11-03, branch `mac-support`. Target: a scan-only Mac
version first (CLI, then agent and app), then fixes and monitors.

Since then the Windows/Linux waves 1-3 were ported (fixes, updates,
malware scanning, self-update, enterprise, hardening): see
[macos-parity.md](macos-parity.md) for the current state and what still needs
a Mac to verify. Checks stay read-only; changes happen only in approved
fixes and update plans, through the agent.

## Rules for every macOS check

- **Read-only.** Run built-in tools (`plutil`, `launchctl`, `csrutil`, ...)
  or read files. Never change state, never contact Apple.
- **Opt in with `Targets::MACOS`.** `Targets::ALL` still means Windows and
  Linux; older checks have no macOS probes.
- **Reuse the id** when the check means the same thing on another platform
  (`os.encryption.root_volume`, `net.firewall.profiles`, ...), so reports read
  the same everywhere. New ids only for Mac-only ideas (`os.hardening.sip`).
- **Unknown is `Error`, never a guess.** A missing plist key may be read as
  Apple's default only when that default is documented, and the evidence must
  say "not set (default ...)".
- **Layout:** pure `parse_*` / `evaluate_*` functions with fixture tests built
  from real command output, plus a thin `#[cfg(target_os = "macos")] mod live`.
  OS checks in `crates/khandaq-os/src/macos/`, network checks in
  `crates/khandaq-network/src/macos.rs`.
- **No admin needed** where possible. Checks that need root set
  `requires_admin: true` and say so instead of passing.

## Phase 1: platform and first checks (done, `macOS: platform detection and first seven checks`)

| Id | What |
|---|---|
| `os.encryption.root_volume` | FileVault |
| `os.hardening.sip` | System Integrity Protection |
| `os.hardening.gatekeeper` | Gatekeeper |
| `os.update.pending_security` | Updates for the installed version, from macOS's cached list |
| `os.update.auto_updates` | Software Update settings (MDM keys first) |
| `os.accounts.autologin` | Automatic login and leftover `/etc/kcpassword` |
| `net.firewall.profiles` | Application firewall |

Also: `OsFamily::MacOS`, `Targets::MACOS`, `sw_vers` detection, and the
`notify` FSEvents build fix.

## Phase 2: exposure and accounts (done, `macOS: sharing, accounts, screen lock, XProtect, hosts and proxy checks`)

| Id | What | Source |
|---|---|---|
| `net.remote.ssh` | Remote Login (SSH server) on | `launchctl print system/com.openssh.sshd` |
| `net.remote.services` | Screen Sharing, Remote Management, File Sharing, Remote Apple Events; one finding per service | `launchctl print system/<service>` |
| `os.hardening.screen_lock` | Password required soon after sleep or screen saver | `sysadminctl -screenLock status` |
| `os.accounts.guest` | Guest account off | `loginwindow` `GuestEnabled` |
| `os.accounts.admins` | Who is in the admin group | `dscl . -read /Groups/admin` |
| `os.hardening.xprotect` | XProtect malware definitions present and recent | `XProtect.bundle` `Info.plist` |
| `net.hosts.redirects` | `/etc/hosts` redirects of well-known domains | Reuse the Linux parser |
| `net.proxy.settings` | System proxy or auto-config set | `scutil --proxy` |

XProtect reads `xprotect version` (macOS 15+) and falls back to the bundle
`Info.plist` files. Only the "off" states were seen on a real Mac; the "on"
states (sharing on, guest on, proxy set) are covered by fixtures written from
Apple's documented output and still need a run on a Mac with them switched on.

## Phase 3: network and persistence parity (done, `macOS: ports, DNS, Wi-Fi, trusted roots, launch items and support checks`)

| Id | What | Source |
|---|---|---|
| `net.ports.listening` | Sockets reachable from the network, risky services flagged | `netstat -anv` (every process, no root needed) |
| `net.dns.servers` | DNS resolvers, split-DNS domains included | `scutil --dns`, Linux rules |
| `net.wifi.encryption` | Security of the current Wi-Fi network | `system_profiler SPAirPortDataType` (about 5 s) |
| `net.certs.roots` | Certificates marked trusted by an admin or the user | `security dump-trust-settings` |
| `os.persistence.services` | Third-party launch daemons and agents; temporary or hidden locations flagged | `plutil` on `/Library/Launch*` and `~/Library/LaunchAgents` |
| `os.lifecycle.support` | macOS major still gets security fixes | `MAJORS` table plus majors Software Update offers |

Notes:
- `netstat` field layout: 10 leading fields for TCP, 9 for UDP, 8 trailing;
  the process name is what is between them (names can contain spaces).
- macOS hides the Wi-Fi name without Location access; the security type is
  still read. Only WPA2 was seen on a real Mac.
- Added trusted roots were only seen as "none"; the "added" output is a fixture.
- Launch items are not yet checked for code signatures (`codesign`), and
  `~/Library/LaunchAgents` is the scanning user's only.
- AirPlay Receiver (ControlCenter on 5000/7000) listens on all interfaces by
  default. It is not flagged, because the risk table only sees the port and
  5000/7000 are also common development servers.
- `os.lifecycle.support`: Apple publishes no end dates; the check assumes
  the newest major and the two before it are supported. Add each new major
  to `MAJORS` in `crates/khandaq-os/src/macos/lifecycle.rs`.

## Phase 4: hardware and software (done, one design question left)

| Id | What | Source |
|---|---|---|
| `sw.inventory` | Apps and Homebrew packages | `Info.plist` of bundles in `/Applications` (one folder deep), `~/Applications`, Safari's cryptex; Homebrew `Cellar` folders |
| `sw.eol` | End-of-life programs | The Windows rules, on this inventory |
| `sw.vuln.kev` | CISA known-exploited vulnerabilities | The Windows check and its version table; the publisher comes from the bundle id |
| `sw.browser.extensions` | Chrome, Chromium, Edge, Brave, Firefox extensions | The shared parser, Mac profile folders |
| `os.hardening.authenticated_root` | Sealed system volume | `csrutil authenticated-root status` |
| `hw.boot.secure_boot` | Startup security on Apple Silicon | `bputil -d`, root only; only the mode and kext fields reach a report, never the chip ID or UUIDs |

Notes:
- `/Applications/Safari.app` is a link, so Safari's protected path is added by
  name; other links are not followed. `brew` is not run: it refuses root.
- **Open question: general vulnerability matching.** OSV does not cover Mac
  apps. `sw.vuln.kev` fails an app only when the version table has a floor
  (browsers and a few others); other matches are information. Homebrew
  formulae could be queried by name, but with false alarms to weigh.
- Not covered: Safari extensions (protected, another format), Intel Macs'
  startup security (T2 chip).

## Phase 5: agent, app and packaging

### 5a: agent as a launchd daemon (done, `macOS: run the agent as a launchd daemon`)

- `khandaq-agent service install|uninstall|start|stop|run` on macOS
  (`crates/khandaq-agent/src/launchd.rs`): system daemon
  `/Library/LaunchDaemons/org.alkhandaq.agent.plist`, root, `RunAtLoad` and
  `KeepAlive`; `stop` unloads it (`launchctl bootout`). Install creates the
  groups `khandaq` (may query) and `khandaq-admin` (may approve) with
  `dseditgroup`.
- Data: `/Library/Application Support/Al-Khandaq` (cache inside it) and
  `/Library/Logs/Al-Khandaq`. `/var` and `/etc` are symlinks on macOS and
  the data-folder hardening refuses symlinked parents, so real paths are
  used. Before this, `Paths::system()` fell back to the Windows default.
- Socket: `/private/var/run/khandaq/khandaq.sock` (macOS has no `/run`).
  Socket paths are limited to about 104 bytes (`SUN_LEN`), so a
  `KHANDAQ_SOCKET` for development must be short (e.g. under `/tmp`).
- Peer identity: `getpeereid` + `getgrouplist`; root or `khandaq-admin` may
  approve. Membership of macOS's own `admin` group is not enough, as a
  non-elevated Windows administrator is not.
- Feed cache: own-uid check used `/proc/self` (absent on macOS) and the
  machine cache pointed at `/var/cache`; both fixed.
- Tests: the whole workspace passes on macOS (737, app excluded). Test fakes
  and demo data use the new `Targets::EVERYWHERE`. The frameworks table now
  maps the macOS-only checks.
- Verified as the logged-in user (console agent, socket, `status`,
  `scan-now`, SIGTERM). **Not yet verified as root under launchd**: install,
  data-folder hardening on the real paths, socket group, reboot.

### Hardening profiles on macOS

Eight settings, in `crates/khandaq-core/src/expert/profiles.rs`: Basic (firewall
on, Guest off, check for updates, Security Responses), Recommended (download
and install updates, stealth mode), Strict (block all incoming). Two new
kinds of target: `MacPreference` (`defaults`, booleans) and `MacFirewall`
(`socketfilterfw`). Left out because undoing them is not a simple write:
FileVault, SIP, Gatekeeper, the per-user screen lock, automatic login.

- Every macOS write is read back, because macOS can refuse one silently.
- Rollback (all platforms) runs last-changed first and re-reads every setting
  at the end. `socketfilterfw --setblockall off` turns the firewall on, so an
  undo in the original order ended with the firewall on and reported success.
- `--getblockall` says "Firewall is blocking all non-essential incoming
  connections." when on, not "set to enabled".
- Verified on a real Mac (2026-11-04): Strict applied and undone from firewall
  off, all eight settings back as they were, "not set" included. Windows and
  Linux were not compiled here; their store matches gained a catch-all arm.

### Malware engine on macOS

The scanner, file watch, rule updater and quarantine now target macOS
(`Targets::EVERYWHERE`); `av.realtime.exec` (fanotify) stays Linux only.

- `safefs`: the Linux link-safe walk works on macOS with `renameatx_np`
  (`RENAME_EXCL`) for the no-replace rename. `/tmp`, `/var` and `/etc` are
  SIP-protected links into `/private`; only those are rewritten before the
  walk, and any other link is refused.
- Folders (`locations.rs`): `/Users/*` homes, `Library/LaunchAgents`,
  `/Library/Launch*`, Chrome, Edge, Brave and Firefox download folders, running
  programs from `ps`. A full scan leaves out `/System`, `/dev`, `/Volumes` and
  `/private/var/vm`.
- **Privacy (TCC):** Desktop, Downloads and Documents need Full Disk Access.
  A process in a user session blocks on a permission prompt when it reads them
  (this hung a console agent's quick scan in testing); a root daemon cannot
  prompt. Only the user or an MDM profile can grant it, so
  `os.privacy.full_disk_access` warns while the agent lacks it, by opening
  `TCC.db`, which fails at once.
- **Detection:** the built-in pack has 4 rules, none for Mach-O; real coverage
  needs `av.rules.update` (YARA Forge), and how much of that targets macOS
  malware has not been measured.
- Verified on a real Mac (2026-11-04): EICAR found on disk and by the live
  file watch (FSEvents). Through the root service: quarantine (folder not
  readable by a user), restore with owner, mode and contents unchanged,
  restore refused over a different file and through a swapped folder link,
  delete. Full Disk Access takes effect without a restart; the check warned
  before and passed after. Quick scan with access: 941 files in 55 s on a
  debug build, 11 skipped, no unreadable folders.
- Licences: `machine_id` reads `IOPlatformUUID` from `ioreg` (seen working in
  the installed agent), so a machine-bound licence has a code to bind to. The licence ledger is `/var/lib/khandaq-licence`, as on
  Linux: uninstall leaves it on purpose, so a reinstall cannot restart a
  licence.

### 5b: tray (decided: the desktop app is the macOS front end)

`khandaq-tray` stays Windows and Linux only. On macOS the Tauri app owns the
menu-bar icon, the menu and alerts: macOS shows notifications reliably only
from an app bundle, and one program avoids two menu-bar icons.

### 5c: desktop app (in progress)

- The desktop app builds and runs on macOS unchanged and shows live results
  from the agent (checked 2026-11-03 against a console agent).
- `packaging/build-macos.sh` assembles `dist/Al-Khandaq.app` by hand, like
  the Linux packages: `Info.plist` (bundle id `org.alkhandaq.app`, as in
  `tauri.conf.json`), an `.icns` made from the logo kit with `sips` and
  `iconutil`, ad-hoc signature. Release builds trust only the keys in
  `keys/release.pub`, so development licences do not work in them; `--debug`
  builds for testing on one Mac.
- Alerts: the app raises them on macOS (`crates/khandaq-app/src/alerts.rs`)
  with `khandaq-tray`'s rules and strings, now a small library of that crate
  (`notify::decide`, `i18n`). Posted through `notify-rust` under the bundle id
  `org.alkhandaq.app`; state in `~/.local/state/khandaq/alerts-state.json`;
  demo mode never alerts. Seen on a real Mac (2026-11-03). `notify-rust` uses
  the deprecated `NSUserNotification` API; a signed build may need
  `UNUserNotificationCenter` later.
- Menu-bar icon: the logo symbol as a template image
  (`icons/tray/tray-macos-template.png`, from the logo kit), "▲" beside it
  while at risk or critical; a click shows the menu. The Windows flyout is not
  built on macOS, where the same click used to open it as well. Seen on a real
  Mac (2026-11-03).
- Open at login: `packaging/macos/org.alkhandaq.app.plist`, a LaunchAgent
  for every user's desktop session that starts the app with `--hidden` (the
  counterpart of the Windows HKLM Run value and Linux XDG autostart). The
  installer (5d) puts it in `/Library/LaunchAgents`. While the app lives only
  in the menu bar it is an "accessory" app with no Dock icon; opening the
  window brings the Dock icon back. Seen on a real Mac (2026-11-03): hidden
  start, open, close to the menu bar, quit.
- Admin prompt (`elevate.rs`): for users outside `khandaq-admin`, the
  standard password dialog (`osascript`, `do shell script ... with
  administrator privileges`) runs the approval helper as root. The helper is
  a root-owned copy at `/usr/local/libexec/al-khandaq/khandaq-approve`, not
  the app in `/Applications`, which the `admin` group can replace; the app
  refuses unless it and every parent are root's alone. The change is an
  `osascript` argument behind `quoted form of`, never script text. Seen on a
  real Mac (2026-11-04): Cancel declined, password approved a quarantine, and
  four injection strings stayed harmless text. The dialog's text is English
  only (macOS localises its own parts); started by hand, not yet from the app
  by a user outside `khandaq-admin`.

### 5d: installer (in progress)

- `packaging/build-macos.sh` also builds the agent and CLI and writes
  `dist/Al-Khandaq-<ver>.pkg` (pkgbuild, files root:wheel, app not
  relocatable): `/Applications/Al-Khandaq.app`; the agent in
  `/usr/local/libexec/al-khandaq` (root's alone, unlike `/usr/local/bin`
  where Homebrew may own it) with `uninstall.sh` and `agent.toml.default`;
  `/usr/local/bin/khandaq` and a `khandaq-agent` link;
  `/Library/LaunchAgents/org.alkhandaq.app.plist`.
- `packaging/macos/scripts`: preinstall stops a running agent; postinstall
  writes `/etc/khandaq/agent.toml` if missing, runs `khandaq-agent service
  install` (daemon and groups), adds the console user to `khandaq`, adds
  existing macOS administrators to `khandaq-admin`, and starts the menu-bar
  app for them. Administrators can grant approval access to another account
  explicitly with `dseditgroup`.
- Installed on a real Mac (2026-11-03): agent elevated under launchd, socket
  `root:khandaq 0660` usable by the user at once, data and logs hardened
  (`root:wheel 0750`), groups made, app in the menu bar.
- Root runs exposed three bugs, fixed: the screen-lock check read root's
  setting (it now asks as the console user, and says so when nobody is
  logged in); launch agents were read from root's home only (now every
  `/Users/*`); and the shared tool lookup searched `/usr/local` first, where
  a user could plant a binary the root agent would run (macOS now searches
  only `/usr/sbin`, `/usr/bin`, `/sbin`, `/bin`, `/usr/libexec`). Confirmed
  after reinstalling (2026-11-03): screen lock 300 s read as the console
  user, 12 launch items including the user's own.
- Universal binaries: `--universal` builds both architectures and joins them
  with `lipo` (always on for release builds; needs the two rustup targets);
  all of it targets macOS 11. The Intel half was run under Rosetta on Apple
  Silicon (CLI scan, agent, app start, tests of core, os and network), not yet
  on an Intel Mac.
- Still to do: Developer ID signing and notarization (until then Gatekeeper
  rejects the app on any other Mac).
- Per-user settings: `os.hardening.screen_lock` asks `sysadminctl` about the
  user running the scan. A root daemon must ask on behalf of the console user
  (or the tray must report it), or the check reads root's setting.

## Later

- Fixes (actions) for Mac: turn on firewall, Gatekeeper, screen lock.
- Monitors: camera/microphone use, remote-access tools starting.
- Real-time malware blocking needs Apple's Endpoint Security entitlement.

## Testing

Each phase is run for real on a Mac before it is merged. Still untested:
Intel Macs, macOS 14/15/27, MDM-managed Macs, runs as root.

## Open questions

1. Firewall severity on Mac: Medium today (Windows/Linux: High).
2. Should an admin daily user be a warning, as security guides advise, when
   most Macs are set up that way?
3. Who adds each new macOS major to `MAJORS` for `os.lifecycle.support`
   (once a year, each autumn)?
