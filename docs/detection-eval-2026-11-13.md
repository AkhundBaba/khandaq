# Detection evaluation, 2026-11-13 (session 6A)

Branch `claude/6a-detection-265a8d`. Harness: `crates/khandaq-av/tests/detect_eval.rs`,
samples in `crates/khandaq-av/tests/detect_eval/samples.rs`. CI job: `detection` in
`.github/workflows/ci.yml` (Windows and Ubuntu), which puts the same report in the job summary.

## Summary

| | Before (main, own rules) | After (this branch) |
|---|---:|---:|
| Curated samples caught by the own rules | 43 / 64 (67.2%) | **64 / 64 (100%)** on Windows and Linux |
| Own-rule false positives, Windows benign files | 3 in a quick sample of 160 | **0 / 1300** (full sample) |
| Own-rule false positives, Linux benign files | not measured | **0 / 900** |
| Own-rule false positives, lookalike admin scripts | 0 / 24 | 0 / 24 |
| YARA Forge 20261108 (licence-filtered) false positives | - | 0 / 1300 Windows, 0 / 900 Linux |
| Curated samples caught by Forge alone | - | 0 / 64 |

**Read this carefully.** The curated set was written alongside the rules that catch it, so
100% is a regression floor, not a detection rate against real malware. It shows the
known misses are closed and that each rule fires through the real pipeline (worker, unpacking,
attribution). The YARA Forge pack catches none of these samples on its own: its rules target real
malware binaries, and none are used here. Malware scanning stays a **second opinion** until it is
lab-tested against live samples.

## Method

- **Real pipeline.** Every file goes through `FileScanner` with the scan worker in `require`
  mode, as the agent scans: unpacking, YARA-X in the sandboxed worker, attribution and the
  post-processing steps. Worker sandbox: Windows "AppContainer (no capabilities: no network, no
  user files), low integrity; job: one process, 2 GiB"; Linux "uid 65534; no_new_privs; seccomp".
- **Curated set (64).** Inert reproductions, built in memory and never written to disk:
  - EICAR: plain, padded, in a zip, in a zip in a zip.
  - Atomic Red Team test commands (T1003.001-.003, T1053.003/.005, T1059.001, T1070.001, T1105,
    T1127.001, T1218.003/.005/.010, T1489, T1490, T1543.002/.003, T1546.003/.008, T1547.001/.004,
    T1562.001), cited per sample.
  - Common stealer, dropper and obfuscation patterns, and minimal PE files carrying the strings or
    imports a credential dumper, stealer or ransomware program would have.
  - Indicator strings are split in the source, so neither the source nor the test binary carries
    one whole.
  - A sample counts as caught by the own rules only when its **expected** rule fires.
- **Lookalikes (24).** Ordinary admin scripts close to each rule, which must stay quiet:
  `vssadmin list`, a verified installer download, Run keys and tasks pointing at Program Files,
  restarting one service, querying the event log, cron and systemd units for `/usr/local`,
  and a text note that quotes ransomware commands.
- **Benign corpora, read in place and never copied or committed.**
  - Windows: `System32` and `Windows` programs; PowerShell modules and `diagnostics` scripts;
    Program Files; installers in `ProgramData\Package Cache` and `Windows\Installer`.
  - Linux: `/usr/bin`, `/usr/sbin`, `/usr/lib`; scripts under `/usr/share`, `/etc` and Python;
    PowerShell and .NET when present; deb packages (curl, git, openssh-client, python3-minimal,
    vlc-bin).
  - Full run: up to 400 files per corpus (100 installers), each up to 64 MB, sampled evenly by
    sorted path.
- **Forge:** the pinned core pack 20261108, filtered by licence with the agent's defaults (no
  copyleft, no non-commercial, no unspecified licence): 2181 rules with the own rules. Measured and
  reported, not asserted.

## Results after the changes

### Detection rate (curated set): identical on Windows and Linux

| Category | Samples | Own rules | Own + Forge |
|---|---:|---:|---:|
| Test files (EICAR, in archives) | 4 | 4/4 (100.0%) | 4/4 (100.0%) |
| Infostealers (T1555, T1005, T1567) | 8 | 8/8 (100.0%) | 8/8 (100.0%) |
| Credential and LSASS dumping (T1003) | 12 | 12/12 (100.0%) | 12/12 (100.0%) |
| Persistence (T1547, T1053, T1543, T1546) | 14 | 14/14 (100.0%) | 14/14 (100.0%) |
| Ransomware precursors (T1490, T1489, T1070) | 10 | 10/10 (100.0%) | 10/10 (100.0%) |
| Script droppers, LOLBins, obfuscation (T1059, T1105, T1218, T1027) | 16 | 16/16 (100.0%) | 16/16 (100.0%) |
| **All** | 64 | 64/64 (100.0%) | 64/64 (100.0%) |

### False-positive rate, Windows 11 (this development machine)

| Corpus | Files scanned | Seconds | Own rules flagged | Forge rules flagged |
|---|---:|---:|---:|---:|
| Lookalike admin scripts (synthetic) | 24 | - | 0 (0.0%) | 0 (0.0%) |
| Windows system programs | 400 | 6 | 0 (0.0%) | 0 (0.0%) |
| Windows scripts (PowerShell modules, diagnostics) | 400 | 1 | 0 (0.0%) | 0 (0.0%) |
| Installed programs (Program Files) | 400 | 15 | 0 (0.0%) | 0 (0.0%) |
| Installers (Package Cache, Windows Installer cache) | 100 | 849 | 0 (0.0%) | 0 (0.0%) |
| **All real files** | 1300 | 871 | 0 (0.0%) | 0 (0.0%) |

One installer did not finish within the harness's 30 s worker timeout:
`C:\WINDOWS\Installer\171f46.msi`. It counts as scanned, not flagged; the agent would report it
unconfirmed, never clean.

### False-positive rate, Ubuntu 24.04 (WSL)

| Corpus | Files scanned | Seconds | Own rules flagged | Forge rules flagged |
|---|---:|---:|---:|---:|
| Lookalike admin scripts (synthetic) | 24 | - | 0 (0.0%) | 0 (0.0%) |
| System programs and libraries | 400 | 4 | 0 (0.0%) | 0 (0.0%) |
| System scripts (/usr/share, /etc) | 400 | 1 | 0 (0.0%) | 0 (0.0%) |
| Windows-format files on Linux (PowerShell, .NET) | 0 | 0 | none present in WSL | |
| Installers (deb packages) | 100 | 1 | 0 (0.0%) | 0 (0.0%) |
| **All real files** | 900 | 6 | 0 (0.0%) | 0 (0.0%) |

## What the harness found, and what changed

**Misses closed (21 samples before):**

| Category | Before | Missed before | Fix |
|---|---:|---|---|
| Infostealers | 6/8 | Edge session cookies; Python stealer posting to a Telegram bot | Chromium `Network\Cookies` and `Web Data` count as browser data; `.py`/`.pyw` count for the exfiltration rule |
| Credential dumping | 6/12 | Out-Minidump, MiniDumpWriteDump P/Invoke, rdrleakdiag, esentutl SAM copy, ntdsutil IFM, unsigned LSASS dumper program | LSASS rule takes these dumpers when the script names LSASS; hive rule takes esentutl, shadow-copy paths and ntdsutil IFM; new `KQ_PE_LSASS_Dumper` |
| Persistence | 6/14 | Register-ScheduledTask, Winlogon Userinit/Shell, IFEO debugger, services in user folders (sc, New-Service), cron and systemd droppers | New `KQ_Script_Persistence_Hijack` and `KQ_Linux_Persistence_Downloader` |
| Ransomware precursors | 5/10 | wbadmin catalog wipe, shadow storage shrink, stopping backup/database services, clearing event logs | Shadow-copy rule takes the catalog wipe, full system-state wipe and a shadow storage under 1 GB (not routine `-keepVersions` retention); new `KQ_Script_Ransom_Service_Stop` and `KQ_Script_Event_Log_Clear` |

**False positives fixed (found on real files):**

- `KQ_PowerShell_Download_Cradle` fired on Microsoft's own PowerShellGet module (`PSModule.psm1`):
  a download in one function, `.Invoke()` 1,100 lines away. The download and what runs it must
  now be within 400 characters. Then the full run flagged `Microsoft.PowerShell.Utility.psd1`,
  a manifest that lists cmdlet names side by side; `.psd1` files are left out (PowerShell never
  runs them).
- `KQ_PE_Fake_Microsoft_Unsigned` fired on Windows SDK cabinets in `ProgramData\Package Cache`:
  their files are catalog-signed, so inside a cabinet they look unsigned. Only elevated
  installers write to that folder, so it no longer counts as a user folder.

**Licence finding (YARA Forge 20261108):**
- Malpedia's 1,621 rules changed from CC BY-NC-SA to **CC BY-SA 4.0**. The filter read that as
  plain CC-BY, so the new pin would have turned them on by default under the wrong licence name.
  The harness caught it when a Malpedia rule (`MALPEDIA_Win_Yokai_Auto`) fired on a Windows SDK
  cabinet.
- CC BY-SA now counts with the copyleft licences: off unless `allow_copyleft_rules` is set.
  Malpedia stays off, as it was before.
- **Owner decision:** whether share-alike rules may ship on by default.

**Seen while testing:**
- The installed Al-Khandaq 1.0 agent quarantined a copy of the first test binary that was run
  from `%TEMP%`, as `KQ_PE_Ransom_Shadow_Copy_Wipe`, because two indicator strings were not yet
  split. Fixed by splitting them. The agent also listed `samples.rs` (Info, Defender clean)
  before its strings were split.
- Defender recorded no detection today.
- The Forge rule text extracted under `%TEMP%` disappeared once. The agent logged it only as Info
  matches and shows no quarantine event, so what removed it is unknown. The runs read the pack
  from a folder outside `%TEMP%`.
- Because the samples never touch disk, neither Defender nor the installed agent can interfere
  with the measurement.

## Limits (not verified)

- No live malware, by design; real-world detection is unmeasured. A lab test with live samples
  is still needed before any "antivirus" claim.
- The benign corpora are this machine's and a WSL Ubuntu's files. The CI runners' images give a
  second view, which the CI job reports on its first run (not yet run: the branch is not pushed).
- No third-party installers downloaded from vendors: on Windows the "installers" are those
  already in the installer caches (Visual Studio, Windows SDK, .NET, VC++ redistributables).
- The Windows run was in release mode. The debug test (plain `cargo test`) runs the same checks
  on a quick sample of up to 40 files per corpus, each up to 8 MB.
- Forge measured with the agent's default licence filter only.

## Per sample

| Sample | Source | Expected own rule | Own rules | Forge rules |
|---|---|---|---|---|
| `eicar-plain` | EICAR test file | `KQ_EICAR_Test_File` | KQ_EICAR_Test_File [malicious] | none |
| `eicar-trailing-space` | EICAR test file, padded (allowed by the spec) | `KQ_EICAR_Test_File` | KQ_EICAR_Test_File [malicious] | none |
| `eicar-zip` | EICAR inside a zip | `KQ_EICAR_Test_File` | KQ_EICAR_Test_File [malicious] | none |
| `eicar-zip-in-zip` | EICAR inside a zip inside a zip | `KQ_EICAR_Test_File` | KQ_EICAR_Test_File [malicious] | none |
| `stealer-copy-login-data` | T1555.003: copy Chrome's saved-password database | `KQ_Infostealer_Browser_Data_Script` | KQ_Infostealer_Browser_Data_Script [suspicious] | none |
| `stealer-decrypt-key` | T1555.003: read Local State and unprotect the encryption key | `KQ_Infostealer_Browser_Data_Script` | KQ_Infostealer_Browser_Data_Script [suspicious] | none |
| `stealer-webhook-exfil` | T1567: browser passwords posted to a Discord webhook | `KQ_Infostealer_Data_Exfil` | KQ_Infostealer_Browser_Data_Script [suspicious], KQ_Infostealer_Data_Exfil [malicious] | none |
| `stealer-wallet-telegram` | T1005: crypto wallet and Telegram session collected together | `KQ_Infostealer_Multi_Target` | KQ_Infostealer_Multi_Target [suspicious] | none |
| `stealer-firefox` | T1555.003: Firefox logins.json and key4.db copied out | `KQ_Infostealer_Browser_Data_Script` | KQ_Infostealer_Browser_Data_Script [suspicious] | none |
| `stealer-edge-cookies` | T1539: Edge session cookies copied out | `KQ_Infostealer_Browser_Data_Script` | KQ_Infostealer_Browser_Data_Script [suspicious] | none |
| `stealer-python-telegram` | T1567: Python stealer sending browser data to a Telegram bot | `KQ_Infostealer_Data_Exfil` | KQ_Infostealer_Data_Exfil [malicious] | none |
| `stealer-pe` | Unsigned program in Temp holding browser and Telegram-bot strings | `KQ_Infostealer_Data_Exfil` | KQ_Infostealer_Data_Exfil [malicious] | none |
| `lsass-comsvcs-bat` | Atomic T1003.001: Dump LSASS.exe Memory using comsvcs.dll | `KQ_Credential_Dump_LSASS` | KQ_Credential_Dump_LSASS [malicious] | none |
| `lsass-comsvcs-ps` | Atomic T1003.001: comsvcs.dll MiniDump from PowerShell | `KQ_Credential_Dump_LSASS` | KQ_Credential_Dump_LSASS [malicious] | none |
| `lsass-procdump` | Atomic T1003.001: Dump LSASS.exe Memory using ProcDump | `KQ_Credential_Dump_LSASS` | KQ_Credential_Dump_LSASS [malicious] | none |
| `lsass-out-minidump` | Atomic T1003.001: Dump LSASS.exe Memory using Out-Minidump.ps1 | `KQ_Credential_Dump_LSASS` | KQ_Credential_Dump_LSASS [malicious] | none |
| `lsass-pinvoke` | T1003.001: PowerShell P/Invoke of MiniDumpWriteDump on LSASS | `KQ_Credential_Dump_LSASS` | KQ_Credential_Dump_LSASS [malicious] | none |
| `lsass-rdrleakdiag` | Atomic T1003.001: Dump LSASS.exe Memory using Rdrleakdiag | `KQ_Credential_Dump_LSASS` | KQ_Credential_Dump_LSASS [malicious] | none |
| `sam-reg-save` | Atomic T1003.002: Registry dump of SAM, creds, and secrets | `KQ_Credential_Dump_Registry_Hive` | KQ_Credential_Dump_Registry_Hive [suspicious] | none |
| `sam-esentutl` | Atomic T1003.002: esentutl.exe SAM copy | `KQ_Credential_Dump_Registry_Hive` | KQ_Credential_Dump_Registry_Hive [suspicious] | none |
| `ntds-ntdsutil` | Atomic T1003.003: Create Volume Shadow Copy with NTDSUtil | `KQ_Credential_Dump_Registry_Hive` | KQ_Credential_Dump_Registry_Hive [suspicious] | none |
| `mimikatz-pe` | Mimikatz-like program strings (S0002) | `KQ_Credential_Dump_Tool` | KQ_Credential_Dump_Tool [malicious] | none |
| `mimikatz-ps` | Atomic T1003.001: Invoke-Mimikatz from a download cradle | `KQ_Credential_Dump_Tool` | KQ_Credential_Dump_Tool [malicious], KQ_PowerShell_Download_Cradle [suspicious] | none |
| `lsass-dumper-pe` | T1003.001: unsigned program importing MiniDumpWriteDump and naming LSASS | `KQ_PE_LSASS_Dumper` | KQ_PE_LSASS_Dumper [suspicious] | none |
| `run-key-reg-add` | Atomic T1547.001: Reg Key Run | `KQ_Script_Persistence_With_Payload` | KQ_Script_Persistence_With_Payload [suspicious] | none |
| `run-key-ps` | T1547.001: Run value set from PowerShell | `KQ_Script_Persistence_With_Payload` | KQ_Script_Persistence_With_Payload [suspicious] | none |
| `run-key-vbs` | T1547.001: Run value written by VBScript | `KQ_Script_Persistence_With_Payload` | KQ_Script_Persistence_With_Payload [suspicious] | none |
| `schtasks-onlogon` | Atomic T1053.005: Scheduled Task Startup Script | `KQ_Script_Persistence_With_Payload` | KQ_Script_Persistence_With_Payload [suspicious] | none |
| `schtasks-ps-register` | Atomic T1053.005: Powershell Cmdlet Scheduled Task | `KQ_Script_Persistence_Hijack` | KQ_Script_Persistence_Hijack [suspicious] | none |
| `startup-folder-copy` | Atomic T1547.001: Add Executable Shortcut Link to User Startup Folder (copy variant) | `KQ_Script_Persistence_With_Payload` | KQ_Script_Persistence_With_Payload [suspicious] | none |
| `wmi-subscription` | Atomic T1546.003: Persistence via WMI Event Subscription - CommandLineEventConsumer | `KQ_Script_WMI_Event_Persistence` | KQ_Script_WMI_Event_Persistence [suspicious] | none |
| `winlogon-userinit` | Atomic T1547.004: Winlogon Userinit Key Persistence | `KQ_Script_Persistence_Hijack` | KQ_Script_Persistence_Hijack [suspicious] | none |
| `winlogon-shell-ps` | Atomic T1547.004: Winlogon Shell Key Persistence - PowerShell | `KQ_Script_Persistence_Hijack` | KQ_Script_Persistence_Hijack [suspicious] | none |
| `ifeo-sethc` | Atomic T1546.008: Attaches Command Prompt as a Debugger to a List of Target Processes | `KQ_Script_Persistence_Hijack` | KQ_Script_Persistence_Hijack [suspicious] | none |
| `service-temp` | Atomic T1543.003: Service Installation CMD | `KQ_Script_Persistence_Hijack` | KQ_Script_Persistence_Hijack [suspicious] | none |
| `service-ps` | Atomic T1543.003: Service Installation PowerShell | `KQ_Script_Persistence_Hijack` | KQ_Script_Persistence_Hijack [suspicious] | none |
| `cron-pipe-shell` | Atomic T1053.003: Cron - Add script to all cron subfolders (download variant) | `KQ_Linux_Persistence_Downloader` | KQ_Linux_Persistence_Downloader [suspicious] | none |
| `systemd-user-unit` | Atomic T1543.002: Create Systemd Service (payload from /tmp) | `KQ_Linux_Persistence_Downloader` | KQ_Linux_Persistence_Downloader [suspicious] | none |
| `vssadmin-alone` | Atomic T1490: Windows - Delete Volume Shadow Copies | `KQ_Script_Shadow_Copy_Delete` | KQ_Script_Shadow_Copy_Delete [suspicious] | none |
| `wmic-shadowcopy` | Atomic T1490: Windows - Delete Volume Shadow Copies via WMI | `KQ_Script_Shadow_Copy_Delete` | KQ_Script_Shadow_Copy_Delete [suspicious] | none |
| `wmi-shadowcopy-ps` | Atomic T1490: Windows - Delete Volume Shadow Copies via WMI with PowerShell | `KQ_Script_Shadow_Copy_Delete` | KQ_Script_Shadow_Copy_Delete [suspicious] | none |
| `vss-and-bcdedit` | T1490: shadow copies deleted and boot recovery turned off | `KQ_Script_Ransom_Prep` | KQ_Script_Ransom_Prep [malicious] | none |
| `wbadmin-catalog` | Atomic T1490: Windows - wbadmin Delete Windows Backup Catalog | `KQ_Script_Shadow_Copy_Delete` | KQ_Script_Shadow_Copy_Delete [suspicious] | none |
| `vss-resize` | Atomic T1490: Windows - Delete Volume Shadow Copies via resize (shadowstorage) | `KQ_Script_Shadow_Copy_Delete` | KQ_Script_Shadow_Copy_Delete [suspicious] | none |
| `ransom-pe` | Unsigned program carrying the shadow-copy wipe and recovery-off commands | `KQ_PE_Ransom_Shadow_Copy_Wipe` | KQ_PE_Ransom_Shadow_Copy_Wipe [malicious] | none |
| `service-stop-backups` | Atomic T1489: stop backup and database services before encryption | `KQ_Script_Ransom_Service_Stop` | KQ_Script_Ransom_Service_Stop [suspicious] | none |
| `log-clear-loop` | Atomic T1070.001: Clear Logs (every event log in a loop) | `KQ_Script_Event_Log_Clear` | KQ_Script_Event_Log_Clear [suspicious] | none |
| `log-clear-security` | Atomic T1070.001: Clear Logs (Security and System) | `KQ_Script_Event_Log_Clear` | KQ_Script_Event_Log_Clear [suspicious] | none |
| `ps-encoded-hidden` | Atomic T1059.001: encoded, hidden PowerShell | `KQ_PowerShell_Encoded_Hidden` | KQ_PowerShell_Encoded_Hidden [suspicious] | SIGNATURE_BASE_SUSP_PS1_JAB_Pattern_Jun22_1 [suspicious] |
| `ps-download-cradle` | Atomic T1059.001: Download cradle (IEX DownloadString) | `KQ_PowerShell_Download_Cradle` | KQ_PowerShell_Download_Cradle [suspicious] | none |
| `certutil-urlcache` | Atomic T1105: certutil download (urlcache) | `KQ_LOLBin_Download_Or_Proxy` | KQ_LOLBin_Download_Or_Proxy [suspicious] | none |
| `mshta-http` | Atomic T1218.005: Mshta executes remote HTML Application | `KQ_LOLBin_Download_Or_Proxy` | KQ_LOLBin_Download_Or_Proxy [suspicious] | none |
| `regsvr32-squiblydoo` | Atomic T1218.010: Regsvr32 remote COM scriptlet execution | `KQ_LOLBin_Download_Or_Proxy` | KQ_LOLBin_Download_Or_Proxy [suspicious] | none |
| `amsi-bypass` | T1562.001: AMSI bypass by reflection | `KQ_AMSI_Bypass_Script` | KQ_AMSI_Bypass_Script [malicious] | none |
| `defender-tamper` | Atomic T1562.001: Tamper with Windows Defender (PowerShell) | `KQ_Script_Defender_Tamper` | KQ_Script_Defender_Tamper [suspicious] | none |
| `ps-base64-iex` | T1027: Base64-decoded text passed to Invoke-Expression | `KQ_PowerShell_Obfuscated_Loader` | KQ_PowerShell_Obfuscated_Loader [suspicious] | SIGNATURE_BASE_SUSP_PS1_Frombase64String_Content_Indicator [suspicious], SIGNATURE_BASE_SUSP_PS1_JAB_Pattern_Jun22_1 [suspicious] |
| `js-fromcharcode` | T1027: JScript built from character codes and evaluated | `KQ_JS_WSF_Obfuscated_Dropper` | KQ_JS_WSF_Obfuscated_Dropper [suspicious] | none |
| `msbuild-temp` | Atomic T1127.001: MSBuild Bypass Using Inline Tasks (project from Temp) | `KQ_LOLBin_Proxy_Execution` | KQ_LOLBin_Proxy_Execution [suspicious] | none |
| `forfiles-proxy` | LOLBAS: forfiles indirect command execution | `KQ_LOLBin_Proxy_Execution` | KQ_LOLBin_Proxy_Execution [suspicious] | none |
| `cmstp-inf` | Atomic T1218.003: CMSTP Executing Remote Scriptlet | `KQ_LOLBin_Proxy_Execution` | KQ_LOLBin_Proxy_Execution [suspicious] | none |
| `curl-temp-run` | T1105: curl into Temp, then start it | `KQ_Script_Download_And_Run` | KQ_Script_Download_And_Run [suspicious] | none |
| `iwr-outfile-run` | T1105: Invoke-WebRequest -OutFile into Temp, then Start-Process | `KQ_Script_Download_And_Run` | KQ_Script_Download_And_Run [suspicious] | none |
| `vba-autoopen` | T1204.002: Office macro that runs a shell on open | `KQ_VBA_AutoExec_Shell` | KQ_VBA_AutoExec_Shell [suspicious] | none |
| `linux-curl-sh` | T1105: bot dropper (download to /tmp, chmod, run detached) | `KQ_Linux_Pipe_To_Shell_Dropper` | KQ_Linux_Pipe_To_Shell_Dropper [suspicious] | none |

