# khandaq-remote

Finds apps that let someone elsewhere see or control this computer —
remote-control and RMM tools, tunnels, employee-monitoring agents and
stalkerware — on Windows 10/11, Windows Server and Ubuntu. Design: the
"Remote access" board, `design/ux-canvas/RemoteAccess.dc.html`.

## Checks, monitor, actions

| Id | Kind | What it does |
|----|------|--------------|
| `sw.remote.installed` | check | One finding per detected app; evidence `subject` = app name so an `Acceptance` can mark it expected (◆). |
| `sw.remote.sessions` | check | Incoming sessions in the last 30 days from TeamViewer, AnyDesk and RustDesk logs. |
| `sw.remote.started` | monitor | Every 10 s: a catalogue process starts, or a new connection to a catalogue domain/port appears. |
| `sw.remote.disable` | action | Stops the app's services and sets them Disabled; records the previous start type. |
| `sw.remote.enable` | action | Restores the recorded start type and restarts what was running. |
| `sw.remote.uninstall` | action | Runs the vendor uninstaller (quiet only if the vendor provides `QuietUninstallString`) or `apt-get remove` / `snap remove` / `flatpak uninstall`. |

Severity (`detect::assess`): employee monitoring or stalkerware running →
High/Fail; starting at boot → Medium; remote tool running, starting at boot
or listening → Medium/Warn; installed but stopped → Low/Warn. Built-in tools
(Quick Assist, Remote Assistance, GNOME Remote Desktop) are reported only
while running.

## Signals

Several per app, all read-only:

- installed: Windows Uninstall keys (HKLM 64/32-bit, loaded user hives); dpkg, snap, flatpak
- services and start type (Windows SCM + registry; systemd unit files, `.wants` links, `systemctl list-units`)
- processes: name and image path (sysinfo), Authenticode signer for matched ones
- autostart: Run/RunOnce, Startup folders; XDG autostart
- TCP table: listening ports and established connections; on Windows, remote
  addresses are matched to catalogue domains through the DNS client cache.
  Browsers and mail/chat clients are never blamed for visiting a vendor's site.
- last incoming session from TeamViewer / AnyDesk / RustDesk logs (last 1 MB only)

## Catalogue and licences

`data/` holds three JSON files merged by name at load (`catalogue.rs`):

- `lolrmm.json` — generated from [LOLRMM](https://lolrmm.io)
  ([GitHub](https://github.com/magicsword-io/LOLRMM)), **Apache-2.0**
  (`data/LICENSE-LOLRMM.txt`), commit `e6a5b6e`. Trimmed to detection fields;
  client-only tools (SSH/RDP/VNC viewers), sync clients and generic patterns
  removed.
- `echap.json` — C2 domains of apps typed `stalkerware` in
  [Echap stalkerware-indicators](https://github.com/AssoEchap/stalkerware-indicators),
  **CC BY 4.0**, commit `4261561`.
- `curated.json` — our own rules (GPL-3.0-only, © Akhund Baba), written from vendor
  documentation: employee monitoring and stalkerware desktop apps, Linux
  packages and units, built-in tools, ports for session logs.

See `data/NOTICE.md`. To regenerate the third-party files, download
`website/public/api/rmm_tools.json` from LOLRMM and `ioc.yaml` from Echap, save
LOLRMM's `yaml/` file list as `lolrmm_yaml_list.txt` next to `rmm_tools.json`
(for per-tool source links), then:

```
python scripts/gen_catalogue.py rmm_tools.json ioc.yaml <lolrmm-commit> <echap-commit>
```

Run `cargo test -p khandaq-remote` afterwards: `no_generic_patterns` fails if a
new entry would match Windows or Linux system files.

## Live scan

```
cargo run -p khandaq-remote --example scan
```

## Known limits

- Domain matching is Windows-only (no cheap system DNS cache on Linux).
- UDP listeners, scheduled tasks and StartupApproved toggles are not read.
- Without elevation, other users' hives and SYSTEM processes' image paths
  (hence signers) are not visible.
- Interactive uninstallers cannot show a window from the session-0 service;
  the action refuses and points to Settings > Apps.
- RustDesk and Linux log paths/formats are best effort.
