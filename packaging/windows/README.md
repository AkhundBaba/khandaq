# Windows installer

`AlKhandaq-<version>-x64.msi` (WiX v5, `Product.wxs` + `UI.wxs`) is the
installer. `AlKhandaq.iss` builds an equivalent `setup.exe` with Inno Setup
for machines without WiX; use the MSI for anything managed (Intune, GPO,
SCCM), because only an MSI gives a product code, clean upgrades and
standard silent switches.

Build: `powershell -ExecutionPolicy Bypass -File packaging\build-windows.ps1`
(see `..\README.md`).

## One tray icon

Windows shows one Al-Khandaq icon: `khandaq-tray.exe`'s. It is small (no
WebView), starts at logon for every user, keeps running when the app is
closed, and is what shows toasts, so notifications never depend on the app
being open. The desktop app adds no icon of its own when `khandaq-tray.exe`
sits next to it; left click on the tray icon asks the app for its flyout and
the menu opens the app. Started without the tray beside it (a developer build,
`--demo`) or on Linux, where `khandaq-tray` has no icon, the app keeps its own.

## What the MSI does

| | |
|---|---|
| Files | `C:\Program Files\Al-Khandaq\` (admin-only): `khandaq-agent.exe`, `khandaq-app.exe`, `khandaq-tray.exe`, `LICENSE.txt`; `bin\khandaq.exe`, and `bin\` is appended to the system `PATH` |
| Start menu | "Al-Khandaq" opens the app |
| Service | `Khandaq`, "Al-Khandaq Security Posture Agent": LocalSystem, automatic start, `khandaq-agent.exe service run`; restarts 60 s after each failure (count resets daily); service SID type *unrestricted*; started at the end of install |
| Tray | `HKLM\...\Run\KhandaqTray`: `khandaq-tray.exe` starts at every user's logon, and right after install and upgrade for the installing user (when setup runs as LocalSystem, only after a self-update, started by the service on every signed-in desktop). Setup closes running trays and apps before replacing them |
| Notifications | AppUserModelID `org.alkhandaq.app` on the Start menu shortcut and under `HKLM\SOFTWARE\Classes\AppUserModelId`; link handler `alkhandaq:` (`HKLM\SOFTWARE\Classes\alkhandaq`) runs `khandaq-app.exe "<link>"`, which only opens a screen. The tray writes the same under HKCU at every start |
| Data | `%ProgramData%\Al-Khandaq` is never created, re-owned or written by setup. Before installing anything, setup runs the new agent's `service prepare-data` (Inno: from `{tmp}` in `PrepareToInstall`; MSI: the deferred `PrepareDataFolder` action as SYSTEM, before `StartServices`). The agent keeps an existing folder only if its `.khandaq-install-id` marker matches this installation's id (`HKLM\SOFTWARE\Akhund Baba\Al-Khandaq\InstallId`, owner SYSTEM, SYSTEM-only DACL); anything else is renamed to `Al-Khandaq.untrusted-<random>` and a fresh folder is created with owner SYSTEM and a protected SYSTEM/Administrators DACL. If the folder is held open by a process, setup stops with the agent's message naming its PID (also in the Application event log, source `Khandaq`). |
| Config | `C:\Program Files\Al-Khandaq\agent.toml`, next to the agent: commented template, SYSTEM and Administrators only, never overwritten or removed by upgrades |
| Finish page | Opt-in checkbox "Open Al-Khandaq": starts the app on its welcome screen as the installing (non-elevated) user |
| Add/Remove Programs | "Al-Khandaq", publisher Akhund Baba, product icon, help and info links to https://akhundbaba.af |
| Licence page | `license.rtf` (GPLv3: the same license text as the root `LICENSE`; scope is in `LICENSING.md`) on the welcome page |

The install folder is fixed. A LocalSystem service has to run from a folder
only administrators can write to; letting users pick, say, `C:\Tools` would
let anyone who can write there replace the service binary.

### Service SID type

The service gets `SERVICE_SID_TYPE_UNRESTRICTED`: its token carries the
per-service SID `NT SERVICE\Khandaq`, so files and keys can be granted to the
agent specifically. `SERVICE_SID_TYPE_RESTRICTED` is not compatible: it makes
the token write-restricted, so every write must also be allowed for the
service SID, Everyone or the logon SID. The agent writes its data folder
(whose DACL names SYSTEM and Administrators) and its fix actions change
registry keys, firewall rules and Windows Update settings that only grant
SYSTEM and Administrators. Moving to *restricted* would need the service SID
added to every one of those, which is not possible for system-owned objects.

### Upgrades

`UpgradeCode` `B6535E8F-15E8-437E-9663-9361F2004ECE` never changes. A newer
MSI (higher `major.minor.patch`) removes the old version first, including
stopping and deleting the service, then installs and starts the new one, so
the service always restarts on the new binaries. `agent.toml` and the data
folder are kept. Installing an older version over a newer one is refused.
Same-version reinstalls are allowed so nightly builds upgrade.

The old version is removed inside the new installation's transaction
(`MajorUpgrade Schedule="afterInstallInitialize"`), so a failed upgrade
rolls back to the old version, service included, instead of leaving
nothing installed.

### Uninstall

"Uninstall" in Settings > Apps runs `msiexec /x` with full UI. A page asks
whether to also delete `%ProgramData%\Al-Khandaq` (settings, scan history,
audit log, logs). The box is unticked: data is kept unless the user ticks it.
The same page warns when files are in quarantine and offers keep (the default),
restore all or delete all. `QUARANTINE_ACTION=keep|restore|delete` sets it
silently, and `/qn` alone keeps them. Fixes and hardening stay applied after any
uninstall (see `docs/admin-guide.md`, section 19.1).

Repair: Settings > Apps > Al-Khandaq > Modify opens the wizard, which offers
Repair; or `msiexec /fa {ProductCode}`. For the Inno setup, run the same
`setup.exe` again. Both keep settings and data.

To make that page possible, Windows Installer's own Add/Remove Programs
entry is hidden (`ARPSYSTEMCOMPONENT`) and the MSI writes its own under
`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Al-Khandaq`. The
built-in entry would uninstall with basic UI, which cannot show custom pages.
Inventory tools that query MSI products by product code
(`Win32_Product`, Intune MSI detection) still see it.

The uninstall stops and deletes the service, removes the program files, the
`PATH` entry, the Run key and the Start menu shortcut. `agent.toml` is a
permanent component, so it stays, and with it `C:\Program Files\Al-Khandaq\`.
Delete the folder by hand if the machine should keep no settings (the file can
hold a licence key, webhook secret and enrolment token).

## Silent and enterprise install

```
msiexec /i AlKhandaq-1.0.0-x64.msi /qn /l*v install.log
msiexec /i AlKhandaq-1.0.0-x64.msi /qn FLEET_URL=https://fleet.example:8443 ENROLL_TOKEN=kqe_... [FLEET_FINGERPRINT=ab12...]
msiexec /i AlKhandaq-1.0.0-x64.msi /qn LICENCE_KEY=KQL1....
msiexec /x AlKhandaq-1.0.0-x64.msi /qn                 (keeps data)
msiexec /x AlKhandaq-1.0.0-x64.msi /qn PURGE_DATA=1    (deletes all settings and data; see docs/admin-guide.md 19.1)
```

`FLEET_URL`, `ENROLL_TOKEN` and `FLEET_FINGERPRINT` write a `[fleet]` section
in `agent.toml` (WiX `IniFile` with `addLine`: the section is created if
missing, and each key in it is added or, if already there, replaced):

```toml
[fleet]
server_url="https://fleet.example:8443"
enroll_token="kqe_..."
fingerprint="ab12..."
```

`ENROLL_TOKEN` is a hidden property: it is not written to the verbose log.
The token stays in `agent.toml` (SYSTEM and Administrators only) after
enrollment; the fleet client never sends it again once it has its own
credentials, and administrators may delete the line. Use single-use or
short-lived tokens (`khandaq-fleet token create --uses N --hours H`).

Fleet settings survive upgrades. An upgrade run without the properties keeps
them; one run with different values replaces those values in `[fleet]`.
Keys you leave out keep their old value. Editing `agent.toml` works too.

The Inno `setup.exe` differs: `/FLEET_URL=` writes a `[fleet]` section only
when `agent.toml` has none yet, and is ignored otherwise; change it by
editing the file. It also ignores all three fleet values if any of them
contains a quote, backslash or control character.

> **Agent support.** The agent on `main` accepts and validates the `[fleet]`
> section but does not yet enroll or report: `khandaq-fleet-client` is not
> wired into the agent yet. The installer side is complete.

`LICENCE_KEY` writes the licence key to agent.toml as `[licence]` / `key="..."`.
It is a hidden property (not in the verbose log); the registry records only
`LicenceKeyProvided=1`, never the key. An upgrade run with a new key replaces
the old one; one run without it keeps it. No key is needed for personal
use, fixes included; a key only adds organisation features. See [docs/licensing.md](../../docs/licensing.md).

Exit codes: 0 success, 3010 success but reboot needed (not expected), 1603
fatal error (read the `/l*v` log). Installing an older version over a newer
one fails with "A newer version of Al-Khandaq is already installed".

### Intune (Microsoft Endpoint Manager)

1. Apps > Windows > Add > **Line-of-business app**, upload the signed MSI.
   Intune reads the product code and version from it.
2. Command-line arguments: `/qn FLEET_URL=https://fleet.example:8443 ENROLL_TOKEN=kqe_...`
   (Intune adds `/i` and its own logging). Use a multi-use token with an
   expiry that covers the rollout.
3. Install context: **Device**. Assign as Required to a device group.
4. Detection is automatic (MSI product code). For upgrades, upload the new
   MSI as a new app with a **supersedence** relationship ("Update", not
   "Replace") to the old one, or just upload it: MajorUpgrade replaces the old
   version in place.
5. Uninstall assignment runs `msiexec /x {ProductCode} /qn`, which keeps data.

For a Win32 app (`.intunewin`) instead, wrap the MSI with the
Microsoft Win32 Content Prep Tool and use
`msiexec /i AlKhandaq-1.0.0-x64.msi /qn FLEET_URL=... ENROLL_TOKEN=...` as the
install command and `msiexec /x {ProductCode} /qn` as uninstall, with an MSI
product code detection rule.

### Group Policy (GPO software installation)

GPO software installation cannot pass properties on a command line, so fleet
settings go in a **transform**:

1. Make `fleet.mst` that sets `FLEET_URL` and `ENROLL_TOKEN` in the Property
   table (Orca from the Windows SDK: open the MSI, Transform > New
   Transform, add the two rows to Property, Transform > Generate Transform).
   The transform holds the token in clear text; keep the share's ACL tight.
2. Copy the MSI and `fleet.mst` to a share readable by **Domain Computers**
   (for example `\\corp\deploy\Al-Khandaq\`).
3. Group Policy Management > a GPO linked to the computers' OU > Computer
   Configuration > Policies > Software Settings > Software installation >
   New > Package, choose the UNC path, **Advanced**, Modifications tab, add
   `fleet.mst`.
4. The computers install at the next restart. For an upgrade, add the new MSI
   to the same GPO and on its Upgrades tab mark it as upgrading the old
   package ("Uninstall the existing package, then install" is not needed;
   MajorUpgrade handles it).

Alternatively, a computer startup script can run the `msiexec /i ... /qn`
command line above.

## Code signing

> **1.0 builds are unsigned (code signing: decided later).** Installers
> and binaries are not code-signed for now and are for **internal testing
> only**. Windows SmartScreen shows an "Unknown publisher" warning for
> them ("More info > Run anyway"), and Smart App Control or application
> control policies may block them. Do not distribute unsigned builds to
> end users.

`sign.ps1` signs files with `signtool` (SHA-256, RFC 3161 timestamp) and
verifies them. `build-windows.ps1` calls it for the four exes before
packaging and for the MSI after. Configure one of:

```
$env:KHANDAQ_SIGN_CERT_THUMBPRINT = '<SHA-1 thumbprint>'   # cert in CurrentUser\My or LocalMachine\My (token, HSM, EV)
# or
$env:KHANDAQ_SIGN_PFX = 'C:\secure\codesign.pfx'
$env:KHANDAQ_SIGN_PFX_PASSWORD = '...'
```

Optional: `KHANDAQ_SIGN_TIMESTAMP_URL` (default `http://timestamp.digicert.com`),
`KHANDAQ_SIGNTOOL`, and `KHANDAQ_SIGN_REQUIRED=1` to fail instead of warn.
With nothing configured the build warns and produces unsigned files.

Sign the exes **before** building the MSI (the MSI embeds them) and the MSI
last. The timestamp keeps signatures valid after the certificate expires.

### Why unsigned builds trigger SmartScreen

Microsoft Defender SmartScreen checks every downloaded executable and MSI
(files carrying the "downloaded from the internet" mark) against a reputation
service. An unsigned file has no publisher to build reputation for, so each
new build starts with none and gets the full-screen "Windows protected your
PC ... Unknown publisher" warning; users must click "More info > Run anyway".
On Windows 11 with **Smart App Control** on, unsigned apps are blocked
outright, and many EDR products and application-control policies (WDAC,
AppLocker publisher rules) block or flag unsigned binaries. A security
product especially should be signed: its service runs as SYSTEM and users
are right to distrust an unsigned one.

Signing ties reputation to the certificate, so it carries over from release
to release once established.

| Certificate | Typical price (2026, per year) | Validation | What it gets you |
|---|---|---|---|
| OV (organisation validated) | about USD 200–500 | CA verifies the organisation | Publisher name in UAC and SmartScreen; reputation builds over downloads and time, so early releases may still warn |
| EV (extended validation) | about USD 300–700 | Stricter organisation checks | Same as OV for SmartScreen since 2024 (Microsoft no longer grants EV certificates instant reputation); still required for kernel-mode drivers via the Hardware Dev Center |
| Microsoft Trusted Signing (Azure Artifact Signing) | about USD 10 per month | Microsoft verifies the organisation | Cloud HSM key, short-lived certificates, works with `signtool` through the Trusted Signing dlib; eligibility rules apply (check the current requirements) |

Since June 2023 the CA/Browser Forum requires code-signing private keys to
live on a hardware token or HSM for OV and EV alike, so expect a USB token or
a cloud HSM (DigiCert KeyLocker, SSL.com eSigner, Azure Key Vault) rather
than a PFX file. With a token the certificate shows up in the certificate
store: use `KHANDAQ_SIGN_CERT_THUMBPRINT`. Prices vary by vendor; check
current offers.

## Manual test (needs an elevated prompt)

Use a VM or test machine; run each in an **elevated** PowerShell.

```
# 1. Install with full UI; tick "Open Al-Khandaq" at the end
msiexec /i dist\AlKhandaq-1.0.0-x64.msi /l*v $env:TEMP\kq-install.log

# 2. Check
Get-Service Khandaq | Format-List Name, Status, StartType
sc.exe qc Khandaq            # LocalSystem, AUTO_START, "...khandaq-agent.exe" service run
sc.exe qfailure Khandaq      # RESTART -- Delay = 60000 milliseconds (x3)
sc.exe qsidtype Khandaq      # UNRESTRICTED
Get-ItemProperty HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run -Name KhandaqTray
(Get-Acl $env:ProgramData\Al-Khandaq).Sddl   # O:SY, protected, SYSTEM + Administrators only
Get-ChildItem $env:ProgramData\Al-Khandaq -Force   # .khandaq-install-id marker present
(Get-Acl "$env:ProgramFiles\Al-Khandaq\agent.toml").Sddl   # SYSTEM + Administrators only
# Pre-created folder (as a standard user, BEFORE installing): mkdir $env:ProgramData\Al-Khandaq
# After install it must be renamed to Al-Khandaq.untrusted-<random>, and the new folder owned by SYSTEM.
# Held open (standard user keeps a handle without delete sharing during setup): setup must fail and
# name that process's PID (MSI log / Application event log, source Khandaq).
# New terminal (PATH change):
khandaq --help
khandaq-agent status            # from C:\Program Files\Al-Khandaq

# 3. Upgrade: rebuild with a higher version in Cargo.toml, then
#    first a forced failure: the old version must come back, service running
msiexec /i dist\AlKhandaq-1.0.1-x64.msi /qn WIXFAILWHENDEFERRED=1 /l*v $env:TEMP\kq-upgrade-fail.log   # exit 1603
Get-Service Khandaq             # Running, still on the old version
#    then the real upgrade
msiexec /i dist\AlKhandaq-1.0.1-x64.msi /qn /l*v $env:TEMP\kq-upgrade.log
Get-Service Khandaq             # Running, on the new binary
# With Defender on, let the agent apply a content bundle before upgrading:
# setup's data-folder walk must still pass (Defender used to block the rules file).

# 4. Fleet settings
msiexec /i dist\AlKhandaq-1.0.0-x64.msi /qn FLEET_URL=https://fleet.example:8443 ENROLL_TOKEN=kqe_test
Get-Content "$env:ProgramFiles\Al-Khandaq\agent.toml"
Select-String kqe_test $env:TEMP\*.log          # the token must not appear in logs

# 5. Uninstall through Settings > Apps > Al-Khandaq > Uninstall:
#    the "Remove Al-Khandaq" page appears with the delete box unticked.
#    Afterwards: service gone, program files gone, agent.toml (and its folder) and data folder kept.
#    Then reinstall and uninstall silently with PURGE_DATA=1: data folder gone.
msiexec /x dist\AlKhandaq-1.0.0-x64.msi /qn PURGE_DATA=1
```

Also test on Windows Server 2019/2022 (no WebView2 by default: the app needs
the Evergreen WebView2 Runtime; the agent, tray and CLI do not) and with
SmartScreen by downloading the MSI through a browser.
