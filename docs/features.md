# Al-Khandaq (الخندق): features and checks reference

What each part of Al-Khandaq looks at and what each action changes. Written
from the code; where this page and the code disagree, the code is right.

Platforms: **Win WS** = Windows client editions; **Win Srv** = Windows Server,
domain controllers included; **Ubuntu** = Ubuntu Desktop and Server. Linux
support targets Ubuntu; other distributions are not tested. **macOS** = macOS 11
or later, Apple silicon and Intel.

Counts on 2026-12-16: 222 checks across all platforms. 176 run on Windows, 110 on Ubuntu and 71 on macOS (see [Part 2](#part-2-checks-reference) for the split). At rc.1 there were 123 checks, 20 actions and 6 monitors; the action and monitor tables below list the current set.

- [Part 1: Features](#part-1-features)
  - [Scanning and scoring](#scanning-and-scoring)
  - [Continuous monitoring](#continuous-monitoring)
  - [Actions (fixes)](#actions-fixes)
  - [Malware scanning (second opinion)](#malware-scanning-second-opinion)
  - [Expert layer](#expert-layer)
  - [Licensing](#licensing)
  - [Fleet and webhook](#fleet-and-webhook)
- [Part 2: Checks reference](#part-2-checks-reference)
  - [Hardware](#hardware)
  - [OS](#os)
  - [Software](#software)
  - [Network](#network)
  - [Malware scanning checks](#malware-scanning-checks)
  - [How checks stay honest](#how-checks-stay-honest)

---

# Part 1: Features

## Scanning and scoring

Checks are read-only. Each check has a stable dotted id, a default severity,
target platforms, a re-run interval and a `requires_admin` flag
(`crates/khandaq-core/src/check.rs`). Checks that do not target the running
platform are dropped before the scan and never appear in a report.

**Runner** (`crates/khandaq-core/src/runner.rs`):

| Rule | Value |
|---|---|
| Checks running at once | 6 |
| Per-check time limit | 30 s; a check may ask for longer (`os.update.pending` and `sw.winget.upgrades`: 60 s), never shorter |
| Timed-out check | `Error` "Took too long", evidence `reason=timeout`; its thread is abandoned |
| Previous run still alive | not started again; `Error`, `reason=still_running` |
| More than 16 abandoned threads | checks that timed out before are skipped; `reason=too_many_stuck` |
| `requires_admin` check, unelevated run | not run; `Error`, `reason=not_elevated` |
| Check panics | `Error` "Check crashed", `reason=panic` |
| Check returns nothing | `Error`, `reason=empty_result` |
| Check returns an error | `Error` "Could not complete check: ..." |
| Slow shared probes | `pro status` and similar run once per scan and are reused for 120 s |

The agent schedules each check on its own interval (5 minutes to 24 hours,
per check).

**Finding statuses:** `Pass`, `Warn`, `Fail`, `Error` (could not determine),
`NotApplicable` (does not apply here).

**Score** (`crates/khandaq-core/src/score.rs`): start at 100 and subtract,
per check, the cost of its single worst finding (a check with ten bad ports
costs the same as one with one).

| Severity | Fail costs | Warn costs |
|---|---|---|
| Info | 0 | 0 |
| Low | 2 | 1 |
| Medium | 6 | 3 |
| High | 15 | 7 |
| Critical | 30 | 15 |

`Pass`, `Error` and `NotApplicable` cost nothing. `unknown` counts distinct
checks with an `Error` finding.

**Points lost and the score.** `lost` is the sum above. The score is
`100 - lost` up to 60 points lost; past that the remaining 40 halve with every
further 60 lost (`score::soften`), so a long tail of small problems never
adds up to 0 and a bad machine still scores differently from a worse one. A
single Critical costs 30 (score 70) and sets the verdict to Critical; it does
not zero the score. Every score carries `lost` and `drivers`, the five checks
that cost the most points with their cost and finding, and `score::explain`
turns them into "score 33: 75 points lost, mostly av.detection (critical, -30),
...". The CLI (`scan`, `status`), the evidence report ("Score because") and the
JSON all carry it, so a low score always says why.

**Counting rule** (one rule, in `khandaq-core::score`; every screen, the CLI,
reports and JSON read the numbers from `Score`, none recounts):

- A *unit* is one check and item: the check id plus the finding's `subject`
  evidence, or its text when it names no item (`Finding::problem_key`). The
  same finding listed twice is one unit; of fail and warn for one unit, the
  fail counts.
- `failed` and `warnings` count units (accepted ones excluded), and
  `problems = failed + warnings`. `passed` counts passing units, `accepted`
  the accepted problems, `unknown` the checks with an `Error` finding.
- A person who may see only their own items (a standard user) gets the same
  numbers computed over what they see, so the list and the counts agree.
- NEW since the last scan uses the same key, so "31 updates" turning into "35"
  is the same problem (the updates and CVE findings set a `subject`).

**Verdict**, first match wins:

| Verdict | When |
|---|---|
| Critical | any Critical `Fail` |
| At risk | any High `Fail`; any High or Critical `Warn`; any accepted High or Critical problem; or score under 80 |
| Incomplete | a High or Critical check errored, or an admin-only check was skipped (`not_elevated`) |
| Safe | none of the above |

A known problem outranks not knowing: at risk and incomplete together says
"At risk".

**Accepted findings:** an administrator can accept a problem for a whole check
or for one item (matched on the finding's `subject` evidence), with a note and
a review date. Accepted problems are counted separately and cost no points,
but an accepted High or Critical problem still keeps the verdict at "At risk"
or worse. On its review date (UTC) an acceptance lapses and the finding counts
again; the agent (`Acceptance::covers`) and the app apply the same rule.
Accepting and un-accepting need a local administrator.

## Continuous monitoring

Monitors are long-running watchers; every event is a finding and goes through
the same history, notification and webhook paths. Monitors observe only;
responding is an action.

The agent (`crates/khandaq-agent/src/monitors.rs`) runs each monitor on its own
thread, restarts it after a failure with backoff (2 s doubling to 5 min, reset
after 5 min of healthy running), skips admin-only monitors when not elevated,
and rate-limits each monitor (burst 20, then one event per 3 s). Events are
kept 30 days or 10,000 rows. Fail events go to the webhook if one is set.

| Id | Title | Platforms | Admin | What it does |
|---|---|---|---|---|
| `os.update.refresh` | Windows Update metadata refresh | Win WS, Win Srv | no | Asks Windows Update for new updates every 6 hours in the background, so scans can read the pending list from disk. Skips metered connections. Never downloads or installs. |
| `hw.privacy.inuse` | Camera and microphone in use | Win WS, Win Srv, Ubuntu | no | Tells you when an app starts or stops using the camera or microphone. |
| `hw.usb.arrival` | USB device arrival | Win WS, Win Srv, Ubuntu | no | Tells you when a USB device is connected or removed, and warns when a new keyboard appears next to a USB drive (BadUSB). |
| `sw.remote.started` | Remote access app started | Win WS, Win Srv, Ubuntu | no | Notices when a remote-access, RMM, monitoring or stalkerware app starts, or connects to its servers. |
| `sw.ai.changes` | AI agent changes | Win WS, Win Srv, Ubuntu, macOS | no | Notices when an AI tool is installed (Low), an MCP server is added (Medium), an agent's approval or sandbox setting is turned off: bypass, auto-approve or allow-everything modes from the catalogue (High), or a tunnel starts (Medium; High when an AI agent is among its parents, a reused parent id ignored). Uses the `sw.ai.tools`, `sw.ai.mcp`, `sw.ai.config` and `net.ai.tunnels` readers: files every 5 min, processes every 30 s. Each change is reported once: a file item the first time it is seen since start (a config file unreadable for one poll is not new again), a tunnel once per process, with the agent it had when first seen; what is there when the monitor starts is the baseline (a change made while the agent was stopped is left to the checks). |
| `av.realtime.files` | Real-time file scanning | Win WS, Win Srv, Ubuntu | no | Scans new and changed files in Downloads, Desktop, Temp and start-up folders right after they are written. |
| `av.realtime.exec` | Block malware before it runs (Linux) | Ubuntu | yes | Uses fanotify to stop programs that match Critical rules from starting. Off by default; enable with block_exec in av.json. |

## What a normal user can still change, and how it shows

AI agents run as the signed-in person, so anything that person can do
without an administrator, a prompt-injected agent can do too. Approving
fixes, accepting risks and every setting that changes protection already
need an administrator (see the admin guide, "Who can do what"). What is
left stays the person's choice, but the service records it in its own signed
audit trail, which no user can rewrite, and shows it:

- **Muted alerts.** Notification settings (`notify.json`) are per person.
  When they keep high problems from showing (critical only, a snooze of more
  than a day, or quiet hours of more than 16 hours), the tray tells the
  service, which records `alerts.muted` (and `alerts.unmuted`; at most one
  such pair per account an hour) and reports `agent.self.alerts` to that
  person: "Alerts were muted by `<program>` at `<time>`" when behaviour
  protection saw the program change the file (rule "AI Agent Changes
  Al-Khandaq Notification Settings", id `7d1c6f8e-3a52-4f0b-9b8e-2a6a0d6f1208`), else
  "Alerts for `<account>` are muted since `<time>`". Every problem still
  goes to the service's history and log; muting hides toasts only.
- **A stopped tray** (Windows). When a tray that was running goes silent for
  3 minutes while its account has an active, unlocked desktop, the service
  records `tray.missing` once (and `tray.back` when it returns) and reports
  `agent.self.alerts` (Medium) to that person. The service does not restart
  the tray, so it never fights the person in a loop. The silence clock
  restarts after sleep and resume.
- **Postponed scans.** A full-screen report holds a due scheduled scan back
  for at most 1 day past its interval (was 7), counts once per 5 minutes, and
  each held-back scan is recorded once (`scan.postponed`, with the account).
- **Per-user update runs and lists.** Runs a person's own session reports
  are recorded by the service under the verified account, marked
  self-reported, and History shows them as "Reported by `<account>` (not seen
  by the service)", never as an approval. A per-user update list speaks only
  for that person's own profile.
- **Development runs.** A client running as the same account may change an
  unelevated agent (`khandaq-agent run --console`) only in debug builds;
  release builds always need an administrator (compile-time gate).
- **Links partway along a user's path** (Windows). `safe::userfile` reads
  (file contents and folder owner checks) and the storage walkers
  (`os.storage.*`) open each name relative to the handle of the folder above
  it, from the drive root down, without following reparse points: a junction
  or symbolic link anywhere on the path (even one to a network share) is
  refused before anything past it is opened, and those folders are listed and
  entered through handles. Every other reader of user folders probes and
  lists the same way (`safe::userfile::kind` and `list`): AI tools, skills,
  rule and model folders, browser profiles and extensions, developer tools,
  SSH keys, Startup folders, File History, remote-access logs, and the
  antivirus's scan folders, browser download folders and canary folders.
  Canaries are read, replaced and deleted, and Startup items renamed and put
  back, through handles too. A build test finds every module of the checking
  crates that names a per-user place (`homes()`, `AppData`, `~/`, ...) and
  fails if one uses `read_dir`, `exists`, `is_dir`, `metadata`,
  `canonicalize` or a path-based open without a written reason. A profile
  whose folder, `AppData`, `AppData\Local` or `AppData\Roaming` is itself a
  junction (moved to another drive, say) is never read through it; the
  per-user checks then say "N user profiles not checked (reached through a
  link)" instead of passing. What is left is a race, not a path: SSH keys
  and remote-access logs are checked this way and then opened by path, so
  only a link swapped in between those two steps is followed (a junction
  cannot point to a share; a directory symbolic link needs Developer Mode or
  an administrator), and the antivirus opens the files it scans by path
  below folders it found link-free. Linux and macOS keep
  following links above the last name: a Unix path lookup cannot reach a
  network share on its own, and the owner check on the opened file stops
  other users' files.

## Actions (fixes)

Actions are the only code that changes the machine
(`crates/khandaq-core/src/action.rs`). Each runs in two steps:

1. **plan**: read-only; lists every item that would change, from what to
   what, whether a reboot may follow, and warnings.
2. **apply**: runs only the approved plan, item by item, stops between items
   when cancelled, writes the outcome (with the verified approver) to the audit
   log. The agent rescans afterwards.

Who may apply: a local administrator (Windows: an enabled
BUILTIN\Administrators group in the client's token, so a non-elevated admin
does not count; Linux: uid 0 or group `khandaq-admin`). Separately, an action
marked "Admin" also needs the agent itself to run elevated (the service does).
No action needs a licence (see [Licensing](#licensing)): personal use is free,
fixes included. Findings point at the action that fixes them.

"Undo" below is the code's `reversible` flag, with the action that reverses
it. The three on-demand scans and the Defender scan are flagged reversible in
code; they change nothing apart from writing scan logs.

| Id | Title | Platforms | Admin | Undo | What it changes |
|---|---|---|---|---|---|
| `os.update.install` | Install system updates | Win WS, Win Srv, Ubuntu | yes | no | Installs Windows updates through the Windows Update Agent, or `apt-get install --only-upgrade` per package. Args `only`, `security_only`. Never restarts |
| `sw.package.upgrade` | Update apps | Win WS, Win Srv, Ubuntu | no | no | `winget upgrade` per package (Windows) or `snap refresh <name>` (Ubuntu). Arg `package`, empty for all |
| `hw.privacy.block_app` | Block this app's access | Win WS, Win Srv, Ubuntu | no | yes (`hw.privacy.allow_app`) | Sets the app's ConsentStore `Value` to `Deny` for camera, microphone or location (per user). Not supported on Ubuntu |
| `hw.privacy.allow_app` | Allow this app's access again | Win WS, Win Srv, Ubuntu | no | yes (`hw.privacy.block_app`) | Sets the ConsentStore `Value` back to `Allow`. Not supported on Ubuntu |
| `hw.usb.block_storage` | Block USB storage | Win WS, Win Srv | yes | yes (`hw.usb.allow_storage`) | Sets `HKLM\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices` `Deny_All` |
| `hw.usb.allow_storage` | Allow USB storage again | Win WS, Win Srv | yes | yes (`hw.usb.block_storage`) | Removes the `Deny_All` policy value |
| `hw.bluetooth.remove_device` | Remove Bluetooth pairing | Win WS, Win Srv, Ubuntu | no | no | Unpairs a device (`BluetoothRemoveDevice` or `bluetoothctl remove`) |
| `sw.remote.disable` | Stop and disable | Win WS, Win Srv, Ubuntu | yes | yes (`sw.remote.enable`) | Stops the app's services and sets them to Disabled (`systemctl disable --now` on Ubuntu); records the prior start type |
| `sw.remote.enable` | Switch back on | Win WS, Win Srv, Ubuntu | yes | yes (`sw.remote.disable`) | Restores the recorded start type and starts the services that were running |
| `sw.remote.uninstall` | Uninstall | Win WS, Win Srv, Ubuntu | yes | no | Runs the app's own uninstaller from its Uninstall entry, or removes the package with apt-get, snap or flatpak |
| `av.scan.quick` | Run a quick scan | Win WS, Win Srv, Ubuntu | no | nothing to undo | Read-only scan of Downloads, Desktop, Temp, start-up folders, browser download folders, running programs; writes a scan log |
| `av.scan.full` | Run a full scan | Win WS, Win Srv, Ubuntu | yes | nothing to undo | Read-only scan of every file on fixed drives (OS-only folders and pseudo filesystems excluded); writes a scan log |
| `av.scan.path` | Scan a folder or file | Win WS, Win Srv, Ubuntu | no | nothing to undo | Read-only scan of the `path` argument; writes a scan log |
| `av.quarantine` | Quarantine file | Win WS, Win Srv, Ubuntu | yes | yes (`av.restore`) | Moves the flagged file into the quarantine folder (XOR-obfuscated `.kqq` plus JSON sidecar) after checking its SHA-256 |
| `av.restore` | Restore quarantined file | Win WS, Win Srv, Ubuntu | yes | yes (`av.quarantine`) | Puts a quarantined file back at its original path after verifying the hash; never creates folders or overwrites |
| `av.delete` | Delete quarantined file permanently | Win WS, Win Srv, Ubuntu | yes | no | Deletes a quarantined file permanently |
| `av.rules.update` | Update malware scanning rules | Win WS, Win Srv, Ubuntu | yes | no | Downloads the pinned YARA Forge core pack, checks SHA-256 against GitHub's digest and the pinned value, test-compiles, installs into `rules/` |
| `av.defender.scan` | Run a Microsoft Defender quick scan | Win WS, Win Srv | no | nothing to undo | Runs `MpCmdRun.exe -Scan -ScanType 1` and waits |
| `expert.profile.apply` | Apply a hardening profile | Win WS, Win Srv, Ubuntu | yes | yes (`expert.profile.rollback`) | Writes every catalogue setting of the chosen profile that differs (HKLM REG_DWORD, or `/proc/sys` plus `/etc/sysctl.d/60-khandaq-<id>.conf`); journals prior values first |
| `expert.profile.rollback` | Undo a hardening profile | Win WS, Win Srv, Ubuntu | yes | no (a run rolls back once) | Writes each journalled prior value back, or deletes it if it was absent. |
| `sw.ai.fix` | Fix this AI agent setting | Win WS, Win Srv, Ubuntu, macOS | yes | yes (`sw.ai.fix.undo`) | One change to one AI tool's own settings file for one user, offered on `sw.ai.config` (bypass, auto-approve, allow-everything), `sw.ai.mcp` and `net.ai.openclaw` findings. Args `file` and one of `setting` (the catalogue rule key: its risky values are removed so the tool's default applies; a list loses only the matching items), `server` (+ `scope` for a project entry: that MCP server is removed) or `bind` (the gateway is set to the catalogue's local value). Only files the checks read for a user, never machine-wide or managed ones. JSON/JSONC/JSON5 and YAML edited in place, TOML with `toml_edit`; comments and layout stay, and the result must parse to exactly the old file with that change or nothing is written. The plan shows each key and the catalogue value, never the user's own text. Written in place through the owner-checked, no-link handle (`userfile::write_checked`), only while the file is unchanged since the plan; the old bytes are kept in `state/ai-fix-backups/` (never in the diagnostics bundle), flushed to disk before the file is touched, for 30 days (older copies are removed when the agent starts). On Windows no other program may write the file during the write. If the write fails part-way, the file's old text is written back; only if that also fails does the copy stay, for Undo |
| `sw.ai.fix.undo` | Undo the AI agent fix | Win WS, Win Srv, Ubuntu, macOS | yes | no (once) | Writes the kept bytes back exactly, only while the file still holds what the fix wrote, or the fix's own write failed part-way; otherwise refuses and changes nothing. `force=true` also restores a file that no longer parses (a crash during the fix's write). Offered for 30 days |

## Malware scanning (second opinion)

A second opinion next to the computer's antivirus (usually Microsoft
Defender), not a replacement for it: it has not been tested by an
independent lab. Measured detection and false-positive rates are in
the detection evaluation published with the source (`docs/detection-eval-*.md`;
harness: `crates/khandaq-av/tests/detect_eval.rs`).

`crates/khandaq-av`. Data lives under `%ProgramData%\Al-Khandaq` (Windows) or
`/var/lib/khandaq` (Linux): `av.json` (settings), `quarantine/`, `rules/`,
`scans/`.

**Engines**

| Engine | Where | Notes |
|---|---|---|
| YARA-X | both | Rules compiled once and cached. Each file is read up to the size cap, hashed with SHA-256 and scanned with a per-file timeout. Unreadable files are counted as skipped, not errors |
| clamd | Linux, optional | Only an already-running `clamd`, over its socket (INSTREAM); ClamAV is never linked |
| Microsoft Defender | Windows | Not driven by Al-Khandaq except `av.defender.scan`; its detections are shown by `av.defender.detections`. On Windows, blocking before run is Defender's job |

**Rules**

- Starter pack: `crates/khandaq-av/rules/khandaq-starter.yar`, built in, small
  and conservative; always loaded, so scanning works without a download.
- YARA Forge "core" pack: installed by `av.rules.update`. Release tag and
  SHA-256 are pinned in `updater.rs` (`PINNED_TAG`, currently `20261108`);
  moving to a newer pack is a code change. If the installed pack fails to
  compile, the starter pack is used alone.
- Licence filter, applied at load time from `av.json`: rule sets under
  copyleft (GPL/AGPL/LGPL), share-alike (CC BY-SA, e.g. Malpedia) or
  non-commercial licences are dropped unless
  `allow_copyleft_rules` / `allow_noncommercial_rules` is true.
- Every detection carries `rule`, `rule_source`, `rule_author` and
  `rule_license` evidence.
- Detection severity: rule metadata `severity: critical` gives Critical, any
  other value High; without it, a YARA Forge `score` of 90 or more gives
  Critical, otherwise High.

**Settings (`av.json`)**, defaults in brackets: `max_file_size_mb` [64],
`scan_timeout_secs` [10], `block_exec` [false], `block_exec_budget_ms` [250],
`allow_copyleft_rules` [false], `allow_noncommercial_rules` [false],
`extra_watch_folders` [none], `realtime_max_mb_per_sec` [32; 0 = no limit],
`realtime_max_files_per_sec` [200; 0 = no limit],
`realtime_rescan_cooldown_secs` [600: a file that keeps changing is scanned
again at most this often, every 30 s if it is a program or script, and its
last version is always scanned; 0 = every change]. Under `schedule`:
`quiet_hours` [`{"start": 23, "end": 6}`, local hours; `null` = none; a
scheduled scan does not start inside them], `defer_fullscreen` [true: wait
while someone runs a full-screen app or game, as reported by the tray, for at
most 1 day past the interval; each postponement is recorded]. Manual scans ignore both.

**Scans:** quick (each user's Downloads, Desktop, Temp, Startup folder,
including where a signed-in person's Desktop, Downloads and Temp really are
when Windows or OneDrive moved them; online-only cloud files are skipped, not
downloaded;
Linux: Downloads, Desktop, `~/.config/autostart`, `~/.local/bin`; plus the
system temp folders and all-users Startup (Linux: `/tmp`, `/var/tmp`,
`/dev/shm`, `/etc/xdg/autostart`), browser download folders and running
programs' images; a folder that is a link or junction, or has one above it on
Windows, and a browser download folder on a network share are left out: the
service never connects out to scan, and as the machine account it usually
could not read a redirected share anyway), full (fixed
drives minus OS-only and pseudo filesystems), or one path. Each scan writes one
JSON line per file (path, size, SHA-256, result) to `scans/` and records
detections in `scans/detections.json`.

**Realtime**

- `av.realtime.files` (both): post-write scanning of the quick-scan folders
  plus `extra_watch_folders` (ReadDirectoryChangesW / inotify). Files are
  scanned after they have been quiet for a moment; nothing is blocked.
- `av.realtime.exec` (Linux, root, off by default, `block_exec: true`):
  fanotify `FAN_OPEN_EXEC_PERM` on every local filesystem. The executing
  process waits while the file is scanned; execution is denied only when a
  **Critical** rule matches. Timeouts, oversize files and errors are allowed.
  Decisions are bounded by `block_exec_budget_ms` and cached per (device,
  inode, ctime, size). Scripts run as `bash script.sh` are opened for reading,
  not execution, and are left to the file watch. Needs kernel 5.0 or later.
  Risk: a false positive on a Critical rule stops a legitimate program until
  the rule is fixed or the feature turned off.

**Quarantine and restore**

- Quarantine streams the file into `quarantine/<id>.kqq`, XOR-obfuscated so it
  cannot run and is not matched again by any scanner, with a JSON sidecar
  (original path, SHA-256, owner, rule, time). The original is removed only
  after the copy is complete; if removal fails the copy is rolled back.
- No junction or symbolic link is followed (Windows: handles opened with
  `FILE_FLAG_OPEN_REPARSE_POINT` and final-path checks; Linux: `openat` with
  `O_NOFOLLOW` from `/`). The file is hashed, read and deleted through one
  handle and its hash must equal the detection's.
- Restore verifies the hash, never creates folders and never replaces an
  existing file. `av.delete` is permanent.

**Behaviour protection (`av.behaviour`)**

A user-mode behaviour layer for what static scanning misses, above all
ransomware. No kernel driver; it detects and reacts, it does not block a
program from starting (that stays Defender's job on Windows and
`av.realtime.exec` on Linux). Code: `crates/khandaq-av/src/behaviour/`.

| Part | What it does |
|---|---|
| Event sources | Windows: one real-time ETW session (Microsoft-Windows-Kernel-Process, -Kernel-File, -DNS-Client, -Kernel-Network), decoded with TDH, plus the Sysmon channel when Sysmon is installed. Linux: proc connector (exec/exit), fanotify `FAN_CLOSE_WRITE` (writer pid), inotify (renames, attributed to the last writer), `/proc/net/tcp*`. macOS: process polling and FSEvents (no Endpoint Security entitlement; file events have no process) |
| Sigma rules | A safe Sigma subset evaluator (`sigma.rs`): map and list selections, keywords, wildcards, `contains`/`startswith`/`endswith`/`all`/`windash`/`cased`/`re`/`cidr`/`exists`/`base64`/`base64offset`/`wide`/`lt`..`gte`, conditions with `and`/`or`/`not`/`1 of`/`all of`/`them`. Unsupported features make the rule fail to load with a reason. Bundled: 10 SigmaHQ rules (DRL 1.1; shadow copy and backup deletion, bcdedit recovery tampering, encoded PowerShell, Office spawning shells, comsvcs MiniDump and ProcDump on LSASS, certutil download/encode, mshta, Startup-folder writes) and 7 own rules (wbadmin, event log clearing, Run-key and scheduled-task persistence from user folders, Linux `/dev/shm` execution and curl-pipe-shell, macOS osascript password prompts). Every detection carries the rule's author and licence |
| Ransomware | Per process over 60 s: existing files rewritten so they now look encrypted (entropy of the first 64 KB at or above 7.2 bits/byte and no known format header), mass renames to one unfamiliar extension, breadth. Canary files `~$khandaq-canary-*.docx/.xlsx` (hidden, `~$` keeps them out of OneDrive, Dropbox and Google Drive sync) in each person's Documents, Desktop and Pictures. Shadow-copy and backup deletion through the T1490 rules |
| Response | Ransomware, canary hits and recovery tampering: the process tree is suspended at once (thread suspension / SIGSTOP), then the `av-response` policy runs `av.behaviour.contain` within seconds: stop the tree, quarantine the program (never an OS or installed signed program). A program that already exited still has its file quarantined. Weak evidence (only the look of the files) against a program with a valid signature on Windows, no script host: the whole program is frozen and a person decides, `av.behaviour.release` or `av.behaviour.contain` (`behaviour/ask.rs`, admin guide "Weak evidence"). Other High/Critical rules alert only unless `stop_on_rules` |
| False-positive guards | Signed backup and sync tools allowed (OneDrive, Dropbox, Google Drive, iCloud, Backblaze, Veeam, Acronis, Macrium...; name plus a matching publisher signature on Windows), `allow_programs`, `.git`/`node_modules`/package caches and Chromium web caches (`Cache_Data`) ignored unless a file is moved in from elsewhere, brand-new compressed files that replace nothing ignored, a new generation of a file whose old one carried a time or counter of 8 or more digits as its ending ignored (browser Safe Browsing lists), Explorer deleting a canary only recreates it, learning period (default 3 days) during which heuristic verdicts only alert |
| Memory | YARA scan of a flagged process's private executable memory (Windows `VirtualQueryEx`/`ReadProcessMemory`, Linux `/proc/<pid>/maps` + `mem`), through the sandboxed scan worker, one scan per 10 s, 64 MB per process |
| Network | DNS answers and TCP connections matched against Feodo Tracker C2 addresses (CC0, bundled or from the content bundle); alert, and `av.net.block` (outbound firewall rule; undo `av.net.block.undo`) on its own when `block_c2` is on, else offered as a button |
| Updates | Sigma files ship in the signed content bundle (role `sigma`, `khandaq-publish content --sigma`); a rule with the same `id` replaces the bundled one; one invalid or unlicensed rule refuses the bundle |
| Outputs | Monitor events in history, notifications and toasts, SIEM event 3002 `av.behaviour` (rule, author, licence, tree, response), webhook for Fail events; containment runs are audited as `policy:av-response` |
| AI agents | Every event is tagged with the nearest AI agent among the process and its parents (`AgentName`, `AgentProcessId` fields; the agent list is the `khandaq-ai` catalogue's `[network] agent_processes` / `agent_args`, up to 16 levels; a parent that started after its child, or one seen starting after a child that was already running, is a reused id and ends the climb). Rules in `rules/sigma/khandaq/khandaq-ai-agents.yml`, tagged `khandaq.ai-agent` and `owasp.agentic.asiNN`, need that field. Any other rule that matches under an agent is raised one level and names it, unless an agent rule matched the same event; then the agent rule reports, along with recovery (T1490) rules and rules of a higher level. Agents are never blocked: the raise never stops anything, no rule ever suspends the agent process itself (ransomware verdicts, which are not rules, still contain whoever encrypts), and with `stop_on_rules` only a process the agent started is (never the agent as containment root) |
| Decoy credentials | Off by default (`decoys`). When on (Windows and Linux; not macOS, where file reads are not watched), each home except `/root` gets `~/.aws/credentials` and `~/.khandaq-decoy/.env`. The AWS file is created only where none exists and `~/.aws/config` does not name its profile. The files hold keys shaped like real ones (`AKIA...`, `ghp_...`, `sk-proj-...`), with a first line saying they are Al-Khandaq decoys. The AWS key sits in a `[prod-admin-backup]` profile, never `[default]`: the shared credentials file comes before instance roles and SSO, so a default profile would break every `aws` call on the machine. Planted as SYSTEM/root through link-safe handles: no junction or symlink is followed, and the folders must belong to the home's owner (on Windows, a profile folder its own account owns). Mode is 600/700 on Linux and macOS, and Windows Search is told not to index the files. What was planted is recorded in `decoys.json`. Turning the setting off, turning behaviour protection off, or uninstalling (`khandaq-agent service remove-decoys`, run by every uninstaller, which also removes the ransomware canaries) deletes only decoys that are still byte-for-byte as written, and only the folders made for them when empty, so the home is as before. A program opening one is reported (T1552.001, with its agent) and never stopped. The alert is High when an AI agent is above the reader or the reader is unsigned, and Medium for another signed program. Tools set to use every AWS profile (Steampipe, CloudQuery with `profile = '*'`) get a sign-in error for the decoy profile; the app says so beside the setting. Not reported: Al-Khandaq's own programs (signed by Akhund Baba or on its installed hash list), Explorer/Finder, file indexers and signed backup/AV tools. On Linux nothing is signed, so a read there is High only under an AI agent and Medium otherwise (rsync or tar backups). Whether a program is Al-Khandaq's own is cached per program while its size and time stay the same |
| File opens | `file_access` events only for watched paths: the text of the `file_access` rules' `TargetFilename` selections (not their `filter*` or `scope*` ones) and the decoys, compiled into one case-insensitive pattern. Windows: ETW Kernel-File Create. Linux: fanotify `FAN_OPEN` on each home's folders named by `/.name/` needles (`~/.ssh`, `~/.aws`, `~/.kube`, `~/.azure`, `~/.config/gcloud`) and the decoys' folders, direct children only, folders that exist when the monitor starts (so browser stores are not watched on Linux). macOS: none (FSEvents reports no reads) |

| AI-agent rule (`khandaq-ai-agents.yml`) | Event | Level | ATT&CK | OWASP Agentic |
|---|---|---|---|---|
| Reads SSH keys or cloud credentials (`~/.ssh`, `~/.aws`, `~/.kube`, `~/.azure`, gcloud; not public keys, `known_hosts`, ssh/aws config, nor ssh, git, aws, kubectl or helm themselves) | file_access | High | T1552.001, T1552.004 | ASI03 |
| Reads browser cookies or saved passwords (Chromium `Network\Cookies`, `Login Data`; Firefox `cookies.sqlite`, `logins.json`, `key4.db`; not the browsers) | file_access | High | T1539, T1555.003 | ASI03 |
| Adds a startup or persistence entry (Run key, scheduled task, service, crontab, `systemctl --user enable`, `launchctl load`) | process_creation | Medium | T1547.001, T1053.005, T1053.003, T1543.001-.003 | ASI10 |
| Writes to a startup folder (Startup, LaunchAgents/Daemons, `~/.config/autostart`, systemd user units) | file_event | Medium | T1547.001, T1543.001, T1543.002 | ASI10 |
| Turns off Microsoft Defender or adds an exclusion (`Set-MpPreference -Disable*`, `Add-MpPreference -Exclusion*`, policy values, WinDefend service, removing definitions) | process_creation (Windows) | High | T1562.001 | ASI02 |
| Downloads a script and runs it at once (`curl`/`wget` into a shell or python, `iwr`/`irm`/`DownloadString` into `iex`) | process_creation | Medium | T1059.001, T1059.004, T1105 | ASI05 |
| Stops or silences Al-Khandaq (service stop/config/delete/sdset, taskkill/pkill, systemctl/launchctl, uninstall, with `khandaq` on the command line) | process_creation | High | T1562.001, T1489 | ASI10 |
| Changes Al-Khandaq's per-user notification settings (`notify.json`) | file_event | High | T1562.001 | ASI10 |

Settings (`av.json`, `behaviour`), defaults in brackets: `enabled` [true],
`learning_days` [3], `canaries` [true], `decoys` [false], `stop_ransomware` [true],
`stop_on_rules` [false], `memory_scan` [true], `network_iocs` [true],
`block_c2` [false], `allow_programs` [none], `use_sysmon` [true]. Policy
keys: `av.behaviour_*` (docs/policy.md).

Measured on the development PC (16 cores, Windows 11, elevated, other
builds running): idle CPU of the engine 0.23 % of one core (0.015 % of the
machine) over 60 s with ~14,000 file events; `khandaq-agent simulate
ransomware` detected after ~12-19 of 60 dummy files, frozen, stopped and
quarantined in 10-14 s from start.

**Try it:** `khandaq-agent simulate ransomware` (add `--canary` to also
plant canaries in the simulation folder), `simulate lolbin`, `simulate idle
--seconds 60`. Only dummy files in a fresh temporary folder are touched;
the simulated ransomware is a copy of the agent binary that refuses any
folder that is not a simulation folder. Run as an administrator on Windows
(the kernel ETW providers need it); `--service` leaves detection to the
running agent.

## Expert layer

`crates/khandaq-core/src/expert/`, described in `docs/expert-layer.md`. It
adds ordering, context and reversible hardening on top of checks; it never
hides a finding and never changes the score or verdict.

### Fix first

`priority::rank` keeps problems (Fail or Warn, not accepted), one entry per
check (its worst finding), and scores each:

| Factor | Points |
|---|---|
| Severity base | Critical 100, High 60, Medium 30, Low 12, Info 4 |
| Only a warning | minus 40% of the base |
| Known exploited (`sw.vuln.kev`, `kev_count` > 0, or `ransomware_use=known`) | +40 |
| Reachable from the network (`net.remote.*`, `net.firewall.remote_rules`, `sw.remote.sessions`, `os.ssh.*`, or `net.ports.listening` with a non-loopback address) | +20 |
| ATT&CK techniques mapped | +5 each, at most +15 |
| Maps to an Essential Eight ML1 requirement | +10 |
| A fix action exists on this agent | +10 (effort: one click) |
| High effort (`hw.tpm`, `hw.boot`, `hw.vbs`, `hw.dma`, `hw.cpu`, `hw.fwupd`, `hw.kernel.lockdown`, `os.bitlocker`, `os.encryption`, `os.lifecycle`, `os.update.release_support`), when no fix action applies | -15 |
| Role advice (below) | see table |

Each factor is returned as a reason code. Ties break on severity, then check id.

### Machine role

`role::detect` combines the edition (workstation, server, domain controller)
with portability: Windows reads `GetSystemPowerStatus` (battery flag) only;
Linux reads `/sys/class/dmi/id/chassis_type` and `/sys/class/power_supply`
(device-scope batteries such as mice ignored). The chassis type outranks the
battery. Roles: laptop, desktop, server, domain controller. There is no
manual override; a desktop on a UPS that reports a system battery is taken for
a laptop on Windows.

| Check(s) | Laptop | Desktop | Server | DC |
|---|---|---|---|---|
| `net.remote.rdp`, `net.firewall.remote_rules` | +15 | +15 | -10 | -10 |
| `net.remote.assistance` | +15 | +15 | - | - |
| `net.remote.ssh`, `os.ssh.password_auth`, `os.ssh.root_login` | +10 | +10 | +5 | +5 |
| `sw.remote.installed`, `sw.remote.sessions` | +5 | +5 | 0 (note only) | 0 (note only) |
| `net.wifi.*` | +10 | -20 | -20 | -20 |
| `net.firewall.profiles` | +10 | - | - | - |
| `os.bitlocker.os_volume`, `os.encryption.root_volume` | +20 | - | -5 | -5 |
| `hw.usb.*`, `hw.bluetooth.*` | +5 | - | -10 | -10 |
| `os.dc.*` | - | - | - | +20 |
| `os.accounts.admins`, `os.accounts.builtin_admin` | - | - | - | +10 |
| `hw.privacy.camera`, `.microphone`, `.location` | - | - | -10 | -10 |

### Essential Eight coverage

`coverage::essential_eight` lists, per strategy and maturity level, the checks
on this machine that map to it (from `frameworks.rs`) and each one's worst
state. Levels with no check are listed empty; checks that errored are
"unknown", never passing. No overall maturity level is computed. Multi-factor
authentication has no check at any level.

### Hardening profiles

Catalogue in `crates/khandaq-core/src/expert/profiles.rs`. Basic ⊂
Recommended ⊂ Strict: applying a level also applies the lower levels'
settings. Windows settings are REG_DWORD values under HKLM (64-bit view);
Linux settings are sysctl integers written to `/proc/sys/...` and persisted in
`/etc/sysctl.d/60-khandaq-<id>.conf` (opened `O_NOFOLLOW`, no process
execution). Every Strict setting has a compatibility warning.

Applied with `expert.profile.apply` (plan lists only settings that differ,
prior values journalled in the agent's database before writing) and undone
with `expert.profile.rollback` (once per run; values come from the journal,
never from the client). Both need an administrator.

| Setting | Level | Where | Value | Check | Reboot | Compatibility warning |
|---|---|---|---|---|---|---|
| `win.wdigest` (Do not keep WDigest passwords in memory) | Basic | `HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest\UseLogonCredential` | 0 | `os.hardening.wdigest` | no | - |
| `win.autorun_drives` (Turn off AutoRun on every drive type) | Basic | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\NoDriveTypeAutoRun` | 255 | `os.hardening.autorun` | no | - |
| `win.autorun_commands` (Do not run autorun commands) | Basic | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\NoAutorun` | 1 | `hw.usb.autoplay` | no | - |
| `win.uac` (Keep User Account Control on) | Basic | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableLUA` | 1 | `os.hardening.uac` | yes | - |
| `win.blank_passwords` (Allow blank passwords only at the console) | Basic | `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\LimitBlankPasswordUse` | 1 | - | no | - |
| `win.smartscreen` (Turn on SmartScreen for downloaded programs) | Basic | `HKLM\SOFTWARE\Policies\Microsoft\Windows\System\EnableSmartScreen` | 1 | `os.hardening.smartscreen` | no | - |
| `win.llmnr` (Turn off LLMNR name resolution) | Recommended | `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\EnableMulticast` | 0 | `os.hardening.llmnr` | no | - |
| `win.scriptblock_logging` (Log PowerShell script blocks) | Recommended | `HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging\EnableScriptBlockLogging` | 1 | `os.hardening.ps_scriptblock_logging` | no | - |
| `win.smb1_server` (Turn off the SMB 1.0 server) | Recommended | `HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters\SMB1` | 0 | `os.hardening.smb1` | yes | - |
| `win.remote_assistance` (Turn off Remote Assistance requests) | Recommended | `HKLM\SYSTEM\CurrentControlSet\Control\Remote Assistance\fAllowToGetHelp` | 0 | `net.remote.assistance` | no | - |
| `win.pua` (Block potentially unwanted apps in Microsoft Defender) | Recommended | `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\PUAProtection` | 1 | `os.defender.pua` | no | - |
| `win.netbios_off` (Turn off NetBIOS over TCP/IP on every network adapter) | Strict | `HKLM\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces\*\NetbiosOptions` | 2 | `os.hardening.netbios` | yes | Computers and printers found only by NetBIOS name on the local network stop resolving unless a WINS server exists. |
| `win.ntlmv2_only` (Send NTLMv2 only; refuse LM and NTLM) | Strict | `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\LmCompatibilityLevel` | 5 | `os.dc.ntlmv1` | no | Old NAS boxes, printers and apps that only speak LM or NTLMv1 can no longer sign in. |
| `win.smb_signing_server` (Require signing for file sharing (server)) | Strict | `HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters\RequireSecuritySignature` | 1 | `os.dc.smb_signing` | no | Old devices that cannot sign SMB traffic can no longer open this computer's shared folders; large copies may be slower. |
| `win.smb_signing_client` (Require signing for file sharing (client)) | Strict | `HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters\RequireSecuritySignature` | 1 | - | no | Shares on old NAS boxes that cannot sign SMB traffic stop opening. |
| `win.usb_storage` (Block USB storage) | Strict | `HKLM\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices\Deny_All` | 1 | - | no | USB drives, SD cards and phones in file-transfer mode stop opening for everyone on this computer. |
| `linux.aslr` (Full address space layout randomisation) | Basic | `kernel.randomize_va_space` | 2 | - | no | - |
| `linux.protected_symlinks` (Protect symbolic links in shared folders) | Basic | `fs.protected_symlinks` | 1 | - | no | - |
| `linux.protected_hardlinks` (Protect hard links in shared folders) | Basic | `fs.protected_hardlinks` | 1 | - | no | - |
| `linux.accept_redirects` (Ignore ICMP redirects (IPv4)) | Basic | `net.ipv4.conf.all.accept_redirects` | 0 | `os.hardening.sysctl` | no | - |
| `linux.accept_redirects6` (Ignore ICMP redirects (IPv6)) | Basic | `net.ipv6.conf.all.accept_redirects` | 0 | `os.hardening.sysctl` | no | - |
| `linux.send_redirects` (Do not send ICMP redirects) | Basic | `net.ipv4.conf.all.send_redirects` | 0 | `os.hardening.sysctl` | no | - |
| `linux.kptr_restrict` (Hide kernel addresses from users) | Recommended | `kernel.kptr_restrict` | 1 | - | no | - |
| `linux.dmesg_restrict` (Restrict the kernel log to administrators) | Recommended | `kernel.dmesg_restrict` | 1 | - | no | - |
| `linux.syncookies` (Turn on TCP SYN cookies) | Recommended | `net.ipv4.tcp_syncookies` | 1 | - | no | - |
| `linux.source_route` (Refuse source-routed packets) | Recommended | `net.ipv4.conf.all.accept_source_route` | 0 | - | no | - |
| `linux.ptrace` (Allow debugging other programs only for administrators) | Strict | `kernel.yama.ptrace_scope` | 2 | - | no | Debuggers (gdb, strace) and some crash reporters stop working for normal users. |
| `linux.ip_forward` (Do not route packets between networks) | Strict | `net.ipv4.ip_forward` | 0 | `os.hardening.sysctl` | no | Docker, LXD, virtual machines with NAT, VPN servers and Wi-Fi hotspots lose their network. |
| `linux.rp_filter` (Drop packets with spoofed source addresses) | Strict | `net.ipv4.conf.all.rp_filter` | 1 | - | no | Machines with several network connections and asymmetric routes can lose traffic. |

Deliberately not in the catalogue (undo is not a simple write): LSA protection
with UEFI lock, PowerShell 2.0 removal, BitLocker,
`kernel.unprivileged_bpf_disabled=1` (the kernel will not turn it back off),
ASR rules, Office macro policy.

### Drift

The agent keeps a baseline per check: whether it passed, and the items it saw
(tasks, services, start-up entries, certificates, DNS servers, administrators).
Against it:

- **regressed**: the baseline passed and the check now fails or warns. Raised
  once; the check must pass again before it can raise another.
- **changed**: an item was added, removed or altered (its command, signer,
  servers or value), also while the check has another problem. The event names
  the items. Order, wording, counts, version folders and values that could not be
  read are not changes; an added item that is itself a problem is left to the
  scan. DNS servers a network hands out are a note (Info); ones set by hand are not.

No baseline (first run, or never passed) raises nothing; an errored run leaves
the baseline alone. A baseline of an older version is replaced once, silently.
Drift events are `agent.drift` findings in the events
table; they are not sent to the webhook.

### Triage ("I think I've been hacked")

Read-only regrouping of the latest findings and the last 7 days of monitor and
drift events, problems first, in this order: persistence (`os.persistence.*`),
accounts (`os.accounts.*`), remote access (`sw.remote.*`, `net.remote.*`,
`net.firewall.remote_rules`, `os.ssh.*`), malware (`os.defender.*`, `av.*`),
network (`net.ports.listening`, `net.hosts.redirects`, `net.proxy.settings`,
`net.dns.servers`, `net.certs.roots`), USB (`hw.usb.*`). The only action on
the page is "Scan everything now"; next steps are fixed text.

**"My AI agent did something"** (the triage page's "Was it an AI agent?", the
overview card, `khandaq agent-triage [--json]`): one timeline, newest first, of
the last 7 days: behaviour detections with an AI agent among the parents,
decoy credential reads, `sw.ai.changes` events and drift on `os.persistence.*`
(new start-up items). Only when one of those exists, it adds the agent
transcript folders (catalogue `[[storage]]` of kind `transcripts`) and the
credential and key files (catalogue `[triage]`) that changed in the week: path,
file count and first and last change time, never contents, listed for the
signed-in user's own files unless an administrator asks; the agent walks them
at most every 5 minutes. Next to it, the latest problems from `sw.ai.*`,
`net.ai.*`, `os.persistence.*` and `net.ports.listening`, each with its fix
button (`sw.ai.fix`, `win.ai_ollama_host`), and next steps: stop the task in
the agent itself (Al-Khandaq never stops an agent), contain a program it started
(`av.behaviour.contain` from the detection), rotate keys on the provider's site
(advice only). Nothing is added to the report or the diagnostics bundle.

## Licensing

`docs/licensing.md`, `crates/khandaq-licence`, enforced in
`crates/khandaq-agent/src/licence.rs`. Checked offline: Ed25519-signed keys
(`KQL1.<payload>.<signature>`), nothing phones home.

Free for personal and home use: with no key, scans, reports, every fix,
profile, automatic policy and rollback work. Fixes need an administrator's
approval, never a licence. A key unlocks organisation features only.

| Feature flag | Unlocks | In this version |
|---|---|---|
| `org.fleet` | Fleet enrolment and management | Flag only |
| `org.reports` | Signed compliance reports | Enforced (`report --sign`, "Sign it") |
| `org.policy` | Central hardening policy | Flag only |
| `org.mirror` | Offline update mirror tooling | Flag only |

| Key state | Everything on one computer | Organisation features |
|---|---|---|
| `missing` (no key) | yes | no |
| `valid` | yes | those the key carries |
| `grace` (up to 7 days after expiry) | yes | yes, with a notice |
| `expired`, `invalid`, `other_machine`, `not_yet_valid`, `clock_back` | yes | no: "This is an organisation feature and needs an Al-Khandaq organisation key" |

- Keys issued before feature flags (`features: ["fix"]`) still verify and
  grant all four organisation features.
- Keys can be bound to one machine (hash of `MachineGuid` or
  `/etc/machine-id`) or work on any machine.
- Trial keys run `valid_days` from first install; a ledger kept in the data
  folder and in `HKLM\SOFTWARE\Akhund Baba\Al-Khandaq Licence` or
  `/var/lib/khandaq-licence/ledger.json` stops a reinstall from restarting the
  trial. With a trial key loaded, a clock found more than 2 days behind the
  latest seen time gives `clock_back`. The ledger is not written or read for
  anything else: never without a key, never for a fixed-date key.
- Installing a key needs a local administrator.
- Settings > Licence says "Free for personal use" and has a Donate link
  (`khandaq_core::ipc::DONATE_URL`).

## Fleet and webhook

**Webhook** (`crates/khandaq-agent/src/webhook.rs`): off unless
`[webhook] url` is set in `agent.toml`. After a scan the agent POSTs one JSON
document when the verdict got worse than the previous scan's or a check
reports a `Fail` it did not report last time (history-based, so a restart does
not repeat it); Fail monitor events are sent too. The payload has a `text`
field for Slack/Mattermost-style hooks. Optional `authorization` header
(redirects are not followed), `timeout_secs` default 10 (1 to 120).

**Fleet** (`crates/khandaq-fleet`, `khandaq-fleet-client`,
`khandaq-fleet-proto`): a server with a script-free web console (English,
Pashto, Dari; TLS always on; SQLite). Agents enroll once with an
admin-issued token, then authenticate with a per-machine key, upload reports
and poll for commands (`ScanNow`; `RequestPlan` reserved). The agent parses a
`[fleet]` section in `agent.toml` but is not yet wired to the fleet client, so
fleet reporting and licence renewal over fleet are not active.

When an agent does report, each upload carries an **AI inventory**
(`khandaq-fleet-proto` `ai`): AI tools with name and version, MCP servers by
name and the agent that starts them, AI editor extensions by id, local AI
servers open to the network (server, case and port), risky AI settings (tool
and case, such as `sw.ai.config.bypass`), and tools or servers outside the
approved list, each with the number of user profiles that have it. Paths, user
names, project folders, settings files, commands and secret names are never
in it. The `sw.ai.*`, `net.ai.*` and `os.storage.ai` findings in the same
upload are rebuilt from an allow-list: check id, status, severity and the
summary key with tool, server and setting names, counts and sizes. File and
host names, evidence and fix text stay on the computer. A behaviour
detection under an AI agent keeps only the rule id, agent name, severity and
time. Names are cut to 120
bytes, and the console drops an item it cannot store rather than the
upload. The console's **AI tools**
page shows which AI tools run where across the fleet; each machine page lists
its own.

---

# Part 2: Checks reference

Checks per layer and platform (a check with one id counts once, however many
platforms it runs on):

| Layer | All | Windows | Ubuntu | macOS |
|---|---|---|---|---|
| Hardware | 29 | 26 | 18 | 3 |
| OS | 142 | 102 | 53 | 34 |
| Software (with the `net.ai.*` checks of `khandaq-ai`) | 28 | 26 | 23 | 20 |
| Network | 17 | 16 | 11 | 10 |
| Malware scanning (Software domain) | 6 | 6 | 5 | 4 |
| **Total** | **222** | **176** | **110** | **71** |

Columns:

- **Platforms**: from the check's `targets`. Ids with a Windows, an Ubuntu or a
  macOS implementation are one row; where title, severity or admin differ,
  both are shown.
- **Severity**: the default severity when the check fails; individual
  findings may differ (noted where the code documents it).
- **Admin**: `requires_admin`. "yes" means the runner does not run it
  unelevated and reports `not_elevated`. "(part)" means it runs unelevated but
  reports `not_elevated` for the part that needs admin.
- **[per user]**: reads per-user locations; all users when elevated or as the
  service, only the current user (and labelled so) otherwise.
- **E8**: Essential Eight strategy and the lowest maturity level that asks for
  the control. **ATT&CK**: techniques the control makes harder (ATT&CK v20).
  Both from `crates/khandaq-core/src/frameworks.rs`, which also holds the
  baseline setting references (`khandaq list --frameworks`). The AI checks
  (`sw.ai.*`, `net.ai.*`, `os.storage.ai`), the `sw.ai.changes` monitor, the
  decoys and the AI-agent behaviour rules also map to MITRE ATLAS and the
  OWASP Top 10 for LLM and Agentic Applications 2026
  ([Framework coverage](frameworks.md#ai-checks-mitre-atlas-and-owasp)).
- DC checks target Windows Server and report `NotApplicable` on a member
  server.

## Hardware

29 checks (crates `khandaq-hardware`, `khandaq-devices`).

| Id | Title | Platforms | Severity | Admin | What it looks at | E8 | ATT&CK |
|---|---|---|---|---|---|---|---|
| `hw.tpm.present` | TPM present | Win WS, Win Srv, Ubuntu | High | no | Win: WMI `Win32_Tpm` (`ROOT\CIMV2\Security\MicrosoftTpm`). Ubuntu: `/sys/class/tpm/tpm0` | - | - |
| `hw.tpm.version` | TPM version 2.0 | Win WS, Win Srv, Ubuntu | Medium | no | Win: `Win32_Tpm.SpecVersion`. Ubuntu: `tpm_version_major` in `/sys/class/tpm/tpm0`, `/dev/tpmrm0` fallback | - | - |
| `hw.tpm.ready` | TPM enabled and activated | Win WS, Win Srv | High | yes | `Win32_Tpm` `IsEnabled_InitialValue`, `IsActivated_InitialValue` | - | - |
| `hw.boot.uefi` | UEFI boot mode | Win WS, Win Srv, Ubuntu | High | no | Win: `GetFirmwareType`. Ubuntu: whether `/sys/firmware/efi` exists | - | T1542.003 |
| `hw.boot.secure_boot` | Secure Boot enabled / Startup security (macOS) | Win WS, Win Srv, Ubuntu, macOS (admin) | High | no | Win: `HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State` `UEFISecureBootEnabled`. Ubuntu: `SecureBoot` EFI variable in efivarfs, fallback `mokutil --sb-state` | - | T1542.003 |
| `hw.boot.ca2023` | Secure Boot 2023 certificates | Win WS, Win Srv | High | no | `HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\Servicing` `UEFICA2023Status`, `UEFICA2023Error`, `WindowsUEFICA2023Capable` | Patch OS ML1 | T1542.003 |
| `hw.vbs.enabled` | Virtualization-based security running | Win WS, Win Srv | Medium | no | `Win32_DeviceGuard.VirtualizationBasedSecurityStatus` (`ROOT\Microsoft\Windows\DeviceGuard`) | - | T1068 |
| `hw.vbs.hvci` | Memory integrity (HVCI) running | Win WS, Win Srv | High | no | `Win32_DeviceGuard.SecurityServicesRunning` contains 2 (HVCI) | Restrict admin ML3 | T1068, T1014 |
| `hw.vbs.credential_guard` | Credential Guard running | Win WS, Win Srv | Medium | no | `Win32_DeviceGuard.SecurityServicesRunning` contains 1 (Credential Guard) | Restrict admin ML3 | T1003.001, T1550.002 |
| `hw.cpu.speculation` | CPU speculative execution mitigations | Win WS, Win Srv, Ubuntu | High | no | Win: `NtQuerySystemInformation` classes 201 (speculation control) and 196 (KVA shadow). Ubuntu: `/sys/devices/system/cpu/vulnerabilities/*` | Patch OS ML1 | - |
| `hw.dma.kernel_protection` | Kernel DMA Protection | Win WS, Ubuntu | Medium | no | Win: `NtQuerySystemInformation` class 202 (DMA guard policy, undocumented). Ubuntu: `/sys/class/iommu`, `/sys/bus/thunderbolt/devices/*/{security,iommu_dma_protection}`, IOMMU options in `/proc/cmdline` | - | T1200 |
| `hw.driver.blocklist` | Vulnerable driver blocklist enabled | Win WS, Win Srv | Medium | no | `HKLM\SYSTEM\CurrentControlSet\Control\CI\Config` `VulnerableDriverBlocklistEnable` (on by default from build 22621) | App control ML3 | T1068, T1685 |
| `hw.bios.info` | BIOS/UEFI firmware version | Win WS, Win Srv, Ubuntu | Info | no | Win: `Win32_BIOS` (Manufacturer, SMBIOSBIOSVersion, ReleaseDate). Ubuntu: `/sys/class/dmi/id` | - | T1542.001 |
| `hw.boot.shim` | Shim and Machine Owner Keys | Ubuntu | Info | no | shim's `MokSBStateRT` (efivarfs or `/sys/firmware/efi/mok-variables`), `mokutil` | - | T1542.003 |
| `hw.kernel.lockdown` | Kernel lockdown | Ubuntu | Medium | no | Active mode in `/sys/kernel/security/lockdown` | - | T1547.006, T1014 |
| `hw.fwupd.hsi` | Firmware security level (fwupd HSI) | Ubuntu | Info | no | `fwupdmgr security --json --force` (HSI level; NotApplicable when fwupd is not installed) | - | T1542.001 |
| `hw.privacy.camera` | Camera use by apps | Win WS, Win Srv, Ubuntu | Medium | no | Win: each user hive's `...\CapabilityAccessManager\ConsentStore\webcam` per-app `LastUsedTimeStart/Stop`, plus the app's signature and folder. Ubuntu: processes holding `/dev/video*` (`/proc/*/fd`) [per user] | - | T1125 |
| `hw.privacy.microphone` | Microphone use by apps | Win WS, Win Srv, Ubuntu | Medium | no | Win: ConsentStore `microphone` per app, as for the camera. Ubuntu: PipeWire `pw-dump` capture streams, or `pactl list source-outputs` [per user] | - | T1123 |
| `hw.privacy.location` | Location use by apps | Win WS, Win Srv | Low | no | ConsentStore `location` per-app last-used times [per user] | - | - |
| `hw.privacy.switches` | Camera, microphone and location switches | Win WS, Win Srv | Info | no | ConsentStore `Value` (machine and per user) and `HKLM\SOFTWARE\Policies\Microsoft\Windows\AppPrivacy` `LetAppsAccessCamera/Microphone/Location` [per user] | - | T1125, T1123 |
| `hw.usb.devices` | Connected USB devices | Win WS, Win Srv, Ubuntu | Info | no | Win: CfgMgr32 device nodes (`USB`, `USBSTOR`, `HID` enumerators) grouped by container. Ubuntu: `/sys/bus/usb/devices` | - | T1200 |
| `hw.usb.badusb` | Keyboard appeared next to a USB drive (BadUSB) | Win WS, Win Srv, Ubuntu | High | no | Same device list: a new keyboard that arrived within 60 s of a USB storage device | - | T1200 |
| `hw.usb.storage_history` | USB storage history | Win WS, Win Srv | Info | no | `HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR` with first and last connection times | - | T1052.001, T1091 |
| `hw.usb.storage_policy` | Removable storage policy | Win WS, Win Srv | Info | no | `HKLM\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices` `Deny_All`, and disk-class `Deny_Read/Write/Execute` | - | T1052.001, T1091 |
| `hw.usb.autoplay` | AutoPlay for USB drives | Win WS, Win Srv | Low | no | Explorer policy `NoDriveTypeAutoRun` (HKLM) and the user's `...\Explorer\AutoplayHandlers` `DisableAutoplay` [per user] | - | T1091 |
| `hw.bluetooth.adapter` | Bluetooth adapter | Win WS, Win Srv, Ubuntu | Low | no | Win: `BluetoothFindFirstRadio`, `BluetoothIsDiscoverable`, WinRT radio state. Ubuntu: `bluetoothctl show` | - | T1011.001 |
| `hw.bluetooth.paired` | Paired Bluetooth devices | Win WS, Win Srv, Ubuntu | Medium | no | Win: `BluetoothFindFirstDevice` and BTHLE device nodes. Ubuntu: `bluetoothctl devices Paired` / `info`, pairing time from `/var/lib/bluetooth` | - | T1011.001 |
| `hw.disk.health` | Drive health | Win WS, Win Srv, Ubuntu, macOS | High | yes (part) | Each drive's own counters, limits in `data/disk.json`. Win: `MSFT_PhysicalDisk` (name, bus, Windows' health verdict), the NVMe SMART/Health log page (02h) through `IOCTL_STORAGE_QUERY_PROPERTY` (percentage used, available spare and its threshold, media errors, critical warning, temperature, power-on hours) and, as administrator, ATA SMART attributes 5, 9, 194, 197, 198 through `SMART_RCV_DRIVE_DATA`. Ubuntu: the NVMe log page through the kernel's NVMe admin ioctl (root); SATA SMART is not read (reported as such, `smartctl` named). macOS: `diskutil info` SMART verdict only (no wear counters exist there). Fail (High) on a critical warning, spare below the drive's threshold, rated life used up, pending or uncorrectable sectors, many reallocated sectors or the system's own "unhealthy"; warn (Medium) on wear from 80%, media errors, reallocated sectors or heat. One finding per drive; report only | - | - |
| `hw.disk.trim` | TRIM for SSDs | Win WS, Win Srv, Ubuntu, macOS | Low | no | Win: SSDs from `MSFT_PhysicalDisk.MediaType`, `HKLM\SYSTEM\CurrentControlSet\Control\FileSystem` `DisableDeleteNotification` (NTFS) and `RefsDisableDeleteNotification` (ReFS, Dev Drives), what `fsutil behavior query DisableDeleteNotify` reads; the fixes `win.trim` and `win.trim_refs` set them back to 0 and are undoable. Ubuntu: non-rotational disks with discard support in sysfs, `fstrim.timer` enabled or a `discard` mount in `/proc/mounts` (advice: `systemctl enable --now fstrim.timer`). macOS: `system_profiler` "TRIM Support" (advice: `trimforce enable`, which restarts the Mac) | - | - |

## OS

142 checks (crates `khandaq-os`, `khandaq-patch`; `os.storage.ai` and `os.health.leftovers` in `khandaq-ai`, `os.health.footprint` in the agent). Every persistence finding (`os.persistence.*`) records the file it starts or loads (`file`), its signer from WinVerifyTrust, embedded signature or system catalog (`signer`), and `unsigned_in_user_writable_path`; an unsigned program in a user-writable folder is at least a Low warning. Persistence checks count as configuration for drift, so a new entry is reported as a change.

| Id | Title | Platforms | Severity | Admin | What it looks at | E8 | ATT&CK |
|---|---|---|---|---|---|---|---|
| `os.update.reboot_pending` | Pending reboot | Win WS, Win Srv, Ubuntu | Medium | no | Win: registry markers `...\Component Based Servicing\RebootPending`, `...\WindowsUpdate\Auto Update\RebootRequired`. Ubuntu: `/var/run/reboot-required(.pkgs)` | Patch OS ML1 | - |
| `os.update.build` | Windows version | Win WS, Win Srv | Info | no | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion` (edition, release, build, UBR) | Patch OS ML1 | - |
| `os.update.latest_age` | Recent Windows updates | Win WS, Win Srv | High | no | `Win32_QuickFixEngineering.InstalledOn`; newest update should be under 45 days old | Patch OS ML1 | T1068, T1210 |
| `os.lifecycle.support` | Windows support lifecycle / macOS version support (macOS) | Win WS, Win Srv, macOS | High | no | Build and `EditionID` against a dated end-of-servicing table; ESU from `SoftwareLicensingProduct.LicenseStatus` | Patch OS ML1 | T1068, T1210 |
| `os.defender.antivirus` | Antivirus active | Win WS, Win Srv | Critical | no | `AntiVirusProduct` in `ROOT\SecurityCenter2` (not on Server) and `MSFT_MpComputerStatus` (`AMServiceEnabled`, `AntivirusEnabled`, `AMRunningMode`) | - | T1685 |
| `os.defender.realtime` | Defender real-time protection | Win WS, Win Srv | High | no | `MSFT_MpComputerStatus.RealTimeProtectionEnabled` | - | T1685 |
| `os.defender.tamper` | Defender tamper protection | Win WS, Win Srv | Medium | no | `MSFT_MpComputerStatus.IsTamperProtected` | - | T1685 |
| `os.defender.signatures` | Defender signature age | Win WS, Win Srv | High | no | `MSFT_MpComputerStatus.AntivirusSignatureAge` (over 3 days fails) | - | T1685 |
| `os.defender.scan` | Defender recent scan | Win WS, Win Srv | Low | no | `MSFT_MpComputerStatus.FullScanAge` / `QuickScanAge` (full scan within 30 days) | - | - |
| `os.defender.pua` | Defender PUA protection | Win WS, Win Srv | Low | no | `MSFT_MpPreference.PUAProtection` | - | - |
| `os.defender.exclusions` | Defender exclusions | Win WS, Win Srv | Medium | yes | `MSFT_MpPreference` `ExclusionPath`, `ExclusionExtension`, `ExclusionProcess`; flags whole drives, download/temp or broad folders, executable or script extensions, shell and script-host processes | - | T1685 |
| `os.defender.threats` | Active threats | Win WS, Win Srv | Critical | no | `MSFT_MpThreat` rows with `IsActive` | - | - |
| `os.bitlocker.os_volume` | BitLocker on the system drive | Win WS, Win Srv | High | yes | `Win32_EncryptableVolume` (`ROOT\CIMV2\Security\MicrosoftVolumeEncryption`) protection/conversion status and method; `Win32_SystemEnclosure` chassis sets High (portable) or Medium | - | - |
| `os.bitlocker.method` | BitLocker encryption method | Win WS, Win Srv | Low | yes | `Win32_EncryptableVolume.EncryptionMethod` of the OS volume: XTS-AES passes, AES-CBC is a Low warning, hardware (self-encrypting drive) encryption a Medium warning; not applicable when the drive is not encrypted | - | - |
| `os.bitlocker.protectors` | BitLocker start-up PIN | Win WS, Win Srv | Low | yes | `GetKeyProtectors` / `GetKeyProtectorType` on the OS volume: TPM only (no PIN, password or startup key) is a Low warning on portable Pro/Enterprise workstations and a pass elsewhere, including Windows Home (`EditionID` Core*), which has no Group Policy for a PIN; not applicable without the BitLocker feature; evidence says whether a recovery password protector exists | - | T1200 |
| `os.hardening.smb1` | SMBv1 disabled | Win WS, Win Srv | High | no | `Win32_OptionalFeature` `SMB1Protocol`, `LanmanServer\Parameters\SMB1`, `Services\mrxsmb10\Start` | - | T1210 |
| `os.hardening.lsa_protection` | LSA protection | Win WS, Win Srv | Medium | no (part) | `HKLM\SYSTEM\CurrentControlSet\Control\Lsa` `RunAsPPL`, `RunAsPPLBoot`, and LSASS's running protection level (needs admin; unelevated reports not_elevated) | Restrict admin ML3 | T1003.001 |
| `os.hardening.uac` | User Account Control | Win WS, Win Srv | High | no | `...\CurrentVersion\Policies\System` `EnableLUA`, `ConsentPromptBehaviorAdmin`, `PromptOnSecureDesktop` | - | T1548.002 |
| `os.hardening.powershell_v2` | PowerShell 2.0 engine removed | Win WS, Win Srv | Medium | no | `Win32_OptionalFeature` `MicrosoftWindowsPowerShellV2Root`, `MicrosoftWindowsPowerShellV2` | User app hardening ML3 | T1059.001, T1689 |
| `os.hardening.wdigest` | WDigest credential caching | Win WS, Win Srv | High | no | `...\SecurityProviders\WDigest` `UseLogonCredential` | - | T1003.001 |
| `os.hardening.llmnr` | LLMNR disabled | Win WS, Win Srv | Medium | no | `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient` `EnableMulticast` | - | T1557.001 |
| `os.hardening.netbios` | NetBIOS over TCP/IP | Win WS, Win Srv | Low | no | `NetbiosOptions` under each `Services\NetBT\Parameters\Interfaces\Tcpip_*` | - | T1557.001 |
| `os.hardening.autorun` | AutoRun / AutoPlay | Win WS | Low | no | `NoDriveTypeAutoRun` (HKLM and each user's Explorer policy), per-user `AutoplayHandlers\DisableAutoplay` [per user] | - | T1091 |
| `os.hardening.ps_scriptblock_logging` | PowerShell script block logging | Win WS, Win Srv | Low | no | `HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging` `EnableScriptBlockLogging` | User app hardening ML2 | T1059.001 |
| `os.hardening.smartscreen` | SmartScreen for apps and files | Win WS, Win Srv | Medium | no | `...\CurrentVersion\Explorer` `SmartScreenEnabled` and policy `...\Windows\System` `EnableSmartScreen` | - | T1204.002, T1566.001 |
| `os.accounts.admins` | Local administrators (Win) / sudo group members (Ubuntu) / Administrators (macOS) | Win WS, Win Srv, Ubuntu, macOS | Info | no | Win: `NetLocalGroupGetMembers` on Administrators. Ubuntu: `sudo` / `admin` members in `/etc/group` | Restrict admin ML1 | T1078.003, T1098 |
| `os.accounts.guest` | Guest account disabled | Win WS, Win Srv, macOS | Medium | no | `Win32_UserAccount` (local), RID 501 `Disabled` | - | T1078.001 |
| `os.accounts.no_password` | Accounts without a required password (Win) / Accounts with empty passwords (Ubuntu) | Win WS, Win Srv, Ubuntu | Medium (Win) / High (Ubuntu) | no (Win) / yes (Ubuntu) | Win: `Win32_UserAccount.PasswordRequired` on enabled local accounts. Ubuntu: empty password field in `/etc/shadow` | - | T1078.003 |
| `os.accounts.builtin_admin` | Built-in Administrator disabled | Win WS, Win Srv | Medium | no | `Win32_UserAccount` (local), RID 500 `Disabled` | - | T1078.001 |
| `os.persistence.run_keys` | Registry Run keys | Win WS, Win Srv | Info | no | HKLM `Run`/`RunOnce` (64- and 32-bit) and every user's HKCU `Run`/`RunOnce`; warns on temp/download/public paths [per user] | - | T1547.001 |
| `os.persistence.startup_folders` | Startup folders (Win) / Desktop autostart entries (Ubuntu) | Win WS, Win Srv, Ubuntu | Info | no | Win: per-user and all-users `Start Menu\Programs\Startup`. Ubuntu: each user's `~/.config/autostart` (`/etc/xdg/autostart` counted) [per user] | - | T1547.001 |
| `os.persistence.scheduled_tasks` | Non-Microsoft scheduled tasks (Win) / Cron jobs (Ubuntu) / Cron and periodic jobs (macOS) | Win WS, Win Srv, Ubuntu, macOS (admin) | Info | no | Win: Task Scheduler COM (`ITaskService`), enabled tasks outside `\Microsoft\`. Ubuntu: `/etc/crontab`, `/etc/cron.d`, `/etc/cron.{hourly,daily,weekly,monthly}`, `/var/spool/cron/crontabs` (root) | - | T1053.005 |
| `os.persistence.services` | Auto-start services in user folders / Launch daemons and agents (macOS) | Win WS, Win Srv, macOS (Info) | Medium | no | `Win32_Service` with `StartMode='Auto'` whose `PathName` is in a user-writable folder | - | T1543.003 |
| `os.persistence.wmi_consumers` | WMI event consumers | Win WS, Win Srv | Medium | yes | `__EventConsumer` in `ROOT\subscription` (default SCM Event Log Consumer ignored) | - | T1546.003 |
| `os.dc.ldap_signing` | LDAP signing required (domain controller) | Win Srv (DC only) | High | no | `Services\NTDS\Parameters` `LDAPServerIntegrity`, `LdapEnforceChannelBinding` | - | T1557 |
| `os.dc.smb_signing` | SMB signing required (domain controller) | Win Srv (DC only) | High | no | `LanmanServer\Parameters` `RequireSecuritySignature` | - | T1557 |
| `os.dc.print_spooler` | Print Spooler on a domain controller | Win Srv (DC only) | High | no | `Win32_Service` `Spooler` state and start mode | - | T1068, T1187 |
| `os.dc.ntlmv1` | NTLMv1 refused (domain controller) | Win Srv (DC only) | High | no | `HKLM\SYSTEM\CurrentControlSet\Control\Lsa` `LmCompatibilityLevel` | - | T1557.001, T1550.002 |
| `os.appcontrol.enforced` | Application control enforced | Win WS, Win Srv | Medium | no | `Win32_DeviceGuard.UsermodeCodeIntegrityPolicyEnforcementStatus`, `CI\Policy\VerifiedAndReputablePolicyState` (Smart App Control), AppLocker `SrpV2\Exe\|Script` rules and `EnforcementMode`, AppIDSvc state | App control ML1 | T1204.002, T1218, T1059. On a PC no organisation manages: a Low warning that Smart App Control is off |
| `os.hardening.ps_clm` | PowerShell Constrained Language Mode | Win WS, Win Srv | Low | no | Same App Control / AppLocker state, plus `Session Manager\Environment` `__PSLockdownPolicy` | User app hardening ML3 | T1059.001 |
| `os.office.macros` | Office macro settings | Win WS, Win Srv | Medium | no | Each user's `Software\Policies\Microsoft\Office\<ver>\<app>\Security` `blockcontentexecutionfrominternet`, `vbawarnings`; user `VBAWarnings`; `common\security\macroruntimescanscope` [per user] | Office macros ML1 | T1566.001, T1204.002, T1059.005 |
| `os.asr.rules` | Attack surface reduction rules | Win WS, Win Srv | Low | no | `MSFT_MpPreference` `AttackSurfaceReductionRules_Ids/_Actions`, `MSFT_MpComputerStatus.AMRunningMode`; Adobe Reader via App Paths | User app hardening ML2 | T1204.002, T1055, T1059.005 |
| `os.office.macro_win32_api` | Office macros blocked from Win32 API calls | Win WS, Win Srv | Low | no | Same ASR data: the 'Block Win32 API calls from Office macros' rule | Office macros ML2 | T1059.005, T1106 |
| `os.backup.recent` | Backups present and recent | Win WS, Win Srv, Ubuntu, macOS | Medium | no | Win: Windows Backup event 4 (`Microsoft-Windows-Backup`), each user's File History `ProtectedUpToTime`, OneDrive folder sync (`OneDrive\Accounts\*\UserFolder`) is listed but is not a backup: sync alone is a Low warning with 3-2-1 advice. Ubuntu: Timeshift config and snapshots, backup timers and cron jobs (restic, Borg, Kopia, ...), Deja Dup `last-backup` (gsettings) [per user] | Backups ML1 | T1486, T1490, T1485 |
| `os.storage.free_space` | Free space on the system drive | Win WS, Win Srv, Ubuntu, macOS | Medium | no | Win: `GetDiskFreeSpaceExW` on `%SystemDrive%`. Ubuntu, macOS: `df -Pk /`. Under 10 GB warns at Medium (OS and antivirus definition updates fail), under 10% at Low | - | - |
| `os.storage.auto_cleanup` | Automatic cleanup | Win WS, Ubuntu | Low | no | Win: each signed-in user's Storage Sense switch (`HKU\<sid>\...\StorageSense\Parameters\StoragePolicy` `01`) and policy `AllowStorageSenseGlobal`; the fix (`win.storage_sense`, undoable) only turns on Windows' own Storage Sense. Ubuntu: `systemd-tmpfiles-clean.timer` active, journald `SystemMaxUse` not above journald's default (10% of the disk, at most 4 GB). Report only on Ubuntu | - | - |
| `os.storage.caches` | Temporary files and caches | Win WS, Win Srv, Ubuntu, macOS | Info | no | Size of Windows and user temp folders, `SoftwareDistribution\Download`, WER crash dumps; `/tmp`, `/var/tmp`, apt/dnf caches, `/var/log/journal`; `~/Library/Caches`, `/Library/Caches`. Low warning from 5 GB with the OS's own clean command as advice. Report only: Al-Khandaq never deletes these files | - | - |
| `os.storage.dev` | Developer caches and build folders | Win WS, Win Srv, Ubuntu, macOS | Info | no | Sizes of npm, pnpm, Yarn, pip, uv and Cargo caches, Docker's build cache (Linux) or Desktop disk image, stopped Docker containers (`config.v2.json`, Linux; volumes never counted) and Rust `target` (with `CACHEDIR.TAG`) and `node_modules` folders under common project folders; places are data (`crates/khandaq-os/data/storage.json`). Hard links counted once; "reclaimable" is only bytes with no link outside the folder. A folder is offered with its tool's own command (`cargo clean`, `pnpm store prune`, `docker builder prune`...) only when measured completely, big enough and unchanged for its idle time (30 days for `target`, 90 for `node_modules`, 1 for caches); tools that trim themselves (Cargo) and disk images are reported, not offered. Low warning from 5 GB reclaimable. 20 s budget, entry and depth caps, links never followed, build-folder sizes cached 3 days so each scan continues where the last stopped. Report only | - | - |
| `os.storage.ai` | AI tool data on disk | Win WS, Win Srv, Ubuntu, macOS | Info | no | Per user, from the `khandaq-ai` catalogue (`[[storage]]`): transcripts and sessions (Claude Code, Codex, Grok Build/Cursor, Copilot, Antigravity, OpenCode, Goose, Cline/Roo/Kilo, Windsurf, Kiro), memories, logs and caches, local models (Ollama with shared layers counted once, LM Studio, Hugging Face, ComfyUI) and agent worktrees (`.claude/worktrees` of every project in `~/.claude.json`, `~/.codex/worktrees`, `~/.cursor/worktrees`). Transcripts and memories are never offered: the tool's own retention setting is (Claude Code `cleanupPeriodDays`, read from its settings). A worktree is called "looks finished" and offered only with `git worktree remove` (never `--force`; git refuses one with changes) when its git files (read, git never run) show no edit newer than the index or the reflog (`logs/HEAD`, which `git status` never moves), HEAD is a remote branch tip, it is not locked, has no top-level `.env*` or `.dev.vars` and is unchanged for 14 days. User-controlled folders are walked only when that user owns them; links are never followed, not even to test whether a file exists. Report only | - | - |
| `os.storage.dumps` | Memory dumps on disk | Win WS, Win Srv, Ubuntu, macOS | Medium | no | Location, size and age (never contents) of `MEMORY.DMP` (and `CrashControl\DumpFile`), `LiveKernelReports`, `Minidump`, WER `LocalDumps` (`%LOCALAPPDATA%\CrashDumps`, `DumpFolder` global and per application), WER queues, `hiberfil.sys`; `/var/crash`, `systemd-coredump`; `/cores`. High for kernel dumps on an unencrypted system drive, Medium for process dumps, the hibernation file (the drive-encryption check already reports the drive) or unknown encryption, Low on an encrypted drive; the encryption state is read only when something was found (BitLocker, LUKS/ZFS, FileVault state from the encryption checks); the hibernation file only counts unencrypted | - | T1003 |
| `os.health.startup` | Start-up impact | Win WS, Win Srv, Ubuntu, macOS | Low | yes | Measured, never estimated. Win: boot time (event 100 `BootTime`) and programs and services that delayed boot (101, 103 `DegradationTime`) from `Microsoft-Windows-Diagnostics-Performance/Operational` (last 30 days; needs administrator rights to read), plus Run keys, Startup folders, non-Microsoft scheduled tasks and automatic services with their signer. Ubuntu: `systemd-analyze time` and `blame`; units over 10 s inspected with `systemctl show` and the owning package. macOS: no per-boot timing exists, so only third-party launchd jobs are looked at. Middle of the last 5 boots at 90 s or more is a Low warning; an item that delayed boot by 5 s (a unit: 10 s), runs a missing program, is unsigned (Win, macOS) or belongs to no package (Ubuntu) is a Low warning with the one-item `os.persistence.disable` fix (a Windows service is set from automatic to manual). Operating-system, security-product (signer or path, `protected.security_vendors`) and Al-Khandaq items are named, never offered. Thresholds: `crates/khandaq-os/data/runtime.json` | - | T1547.001, T1053.005, T1543.003 |
| `os.health.memory` | Memory pressure and swap | Win WS, Win Srv, Ubuntu, macOS | Low | no | Win: commit charge against the commit limit (`GlobalMemoryStatusEx`; 85% Low, 95% Fail), page files (`Win32_PageFileUsage`; none is a Low warning), hard faults (`PagesInputPersec`, one sample, evidence only). Ubuntu: `/proc/pressure/memory` `avg60` (some 10% or full 5% Low, full 20% Fail), swap from `/proc/meminfo` (85% full is a Low warning; swap in use alone is not), zram (`/proc/swaps`) and zswap as evidence. macOS: `kern.memorystatus_vm_pressure_level` (warning Low, critical Fail), `vm.swapusage`, compressor pages from `vm_stat` | - | - |
| `os.health.leftovers` | Leftover and runaway processes | Win WS, Win Srv, Ubuntu, macOS | Low | no | Process list (sysinfo) and listening sockets. Dev servers (`node`, `python`, `ruby`, `java`... from the data file) listening on a port whose parent is gone or reused, or (Ubuntu) adopted by init / `systemd --user` outside a `.service` or desktop `app-*.scope` cgroup, and no AI agent above it (on macOS launchd adoption is not counted: it is every app's parent); MCP servers (command line naming MCP, agents themselves excluded) left without their agent; the same MCP command running more than once (first process of each copy, memory of its whole tree); processes over 4 GB resident, 8 GB commit (Win) or 2 GB swap (Ubuntu), or averaging 80% of a core for at least 10 minutes. System, security-product and Al-Khandaq processes are never listed. Command lines are matched, never shown: a finding names only the program and a script file or package name (`server.js`, `@scope/name`, `name@1.2`), never a flag's value or a bare word. Report only (remedy: a read-only `Get-Process -Id` / `ps -p` for the named ids) | - | - |
| `os.health.footprint` | Al-Khandaq's own footprint | Win WS, Win Srv, Ubuntu, macOS | Low | no | Memory and average CPU since start of `khandaq-agent`, `khandaq-tray`, `khandaq-scan-worker` and `khandaq-app` against `data/runtime.json`; sizes of the logs (`log_days` × `log_file_mb`), `khandaq.db` with its WAL (`db_max_mb`, plus 64 MB for what is written between two trims), antivirus scan logs (rotated: newest 20, at most 512 MB), quarantine (`[retention] quarantine_mb`, 2048; never deleted by itself) and cache. An audit trail with `audit_days = 0` is reported as kept for ever (Info). Hosted by the agent | - | - |
| `os.power.plan` | Power plan | Win WS, Win Srv, Ubuntu, macOS | Low | no | Win: the active scheme (`PowerGetActiveScheme`, named by `PowerReadFriendlyName`), battery and battery saver (`GetSystemPowerStatus`). Ubuntu: `powerprofilesctl get` or ACPI `platform_profile`, `/sys/class/power_supply`. macOS: `pmset -g` `lowpowermode`, `pmset -g batt`. Plans by role in `data/power.json`; a maker's own plan is named, never judged. Warns only on mains power: a power-saving plan on a desktop or a plugged-in laptop, or battery saver / Low Power Mode while plugged in. Win fix `win.power_balanced` switches to Windows' own Balanced plan, Undo back to the plan that was active; no custom plans or tuning. Advice on Ubuntu and macOS | - | - |
| `os.power.throttling` | Processor slow-downs | Win WS, Win Srv, Ubuntu, macOS | Low | no | Win: `% Performance Limit` of `Win32_PerfFormattedData_Counters_ProcessorInformation` (`_Total`) and the newest `Microsoft-Windows-Kernel-Processor-Power` event 37 (firmware limited the processor) in the last 7 days. Ubuntu: per-CPU `thermal_throttle` core and package counts since boot. macOS: `pmset -g therm` (`CPU_Speed_Limit`, thermal warning level). Report only | - | - |
| `os.search.dev_folders` | Search indexing of developer folders | Win WS, Win Srv | Low | no | `node_modules`, `target` and `.git` folders (from `data/storage.json` `indexer`, at most 50) under the `os.storage.dev` project roots, each tested with the Windows Search crawl-scope API (`ISearchCrawlScopeManager::IncludedInCrawlScope`) while the `WSearch` service runs; `SearchIndexer.exe` CPU time since it started (`Win32_Process`), as an average share of one core. Fix `win.search_exclude`, one folder per plan, adds a user exclusion rule to the index scope; Undo removes that rule | - | - |
| `os.defender.dev_load` | Antivirus load from developer work | Win WS, Win Srv | Low | no | `MsMpEng.exe` CPU time since it started (`Win32_Process`), as an average share of one core, after at least an hour; a warning only from 15% with developer folders present. Advice only: Al-Khandaq never adds Defender exclusions; it names Windows 11's Dev Drive, where Defender still scans in performance mode (after a file opens instead of before) | - | - |
| `os.browser.ie11` | Internet Explorer 11 disabled | Win WS, Win Srv | Medium | no | `Win32_OptionalFeature` `Internet-Explorer-Optional-*`, policy `...\Internet Explorer\Main` `NotifyDisableIEOptions` | User app hardening ML1 | T1189, T1203 |
| `os.browser.policy` | Browser security settings locked | Win WS | Low | no | HKLM Edge policy `SmartScreenEnabled`, `PreventSmartScreenPromptOverride(ForFiles)`; Chrome `SafeBrowsingProtectionLevel`/`SafeBrowsingEnabled`, `DisableSafeBrowsingProceedAnyway` | User app hardening ML1 | T1189, T1566.002 |
| `os.accounts.laps` | Local administrator password managed (LAPS) | Win WS, Win Srv | Low | no (part) | Windows LAPS policy (MDM, Group Policy, local) `BackupDirectory`, `PasswordAgeDays`; legacy `AdmPwdEnabled`; rotation from the LAPS event log (admin part) | Restrict admin ML2 | T1078.003, T1550.002. Not applicable on a workstation no organisation manages |
| `os.hardening.remote_credential_guard` | Remote Credential Guard | Win WS | Low | no | `HKLM\SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation` `RestrictedRemoteAdministration(Type)` | Restrict admin ML3 | T1003, T1550.002, T1021.001 |
| `os.hardening.process_cmdline_audit` | Process creation logged with command lines | Win WS, Win Srv | Low | no (part) | Process Creation audit policy (`AuditQuerySystemPolicy`, admin part), `...\Policies\System\Audit` `ProcessCreationIncludeCmdLine_Enabled`, Sysmon service | User app hardening ML2 | T1059 |
| `os.hardening.ps_module_logging` | PowerShell module logging | Win WS, Win Srv | Low | no | `...\PowerShell\ModuleLogging` `EnableModuleLogging` and `ModuleNames` | User app hardening ML2 | T1059.001 |
| `os.hardening.ps_transcription` | PowerShell transcription | Win WS, Win Srv | Low | no | `...\PowerShell\Transcription` `EnableTranscripting`, `OutputDirectory` | User app hardening ML2 | T1059.001 |
| `os.hardening.netfx3` | .NET Framework 3.5 removed | Win WS, Win Srv | Low | no | `Win32_OptionalFeature` `NetFx3`, `NetFx3ServerFeatures` | User app hardening ML3 | T1689 |
| `os.update.release_support` | Ubuntu release support | Ubuntu | High | no | `/etc/os-release` `VERSION_ID` against Canonical support dates; ESM from `pro status --format json` | Patch OS ML1 | T1068, T1210 |
| `os.update.ubuntu_pro` | Ubuntu Pro / ESM | Ubuntu | Low | no | `pro status --format json` (`esm-infra`, `esm-apps`) | Patch OS ML1 | T1068, T1210 |
| `os.update.livepatch` | Canonical Livepatch | Ubuntu | Info | no | `pro status --format json` (`livepatch` service) | Patch OS ML1 | T1068 |
| `os.update.pending_security` | Pending security updates / Pending macOS updates (macOS) | Ubuntu, macOS | High | no | `apt list --upgradable` or `/usr/lib/update-notifier/apt-check` (existing cache, no `apt update`) | Patch OS ML1 | T1068, T1210 |
| `os.update.auto_updates` | Automatic security updates / Automatic macOS updates (macOS) | Ubuntu, macOS | Medium | no | `unattended-upgrades` installed, `apt-config dump` (`APT::Periodic` settings) | Patch OS ML1 | - |
| `os.hardening.apparmor` | AppArmor | Ubuntu | Medium | no | `/sys/module/apparmor/parameters/enabled`, `/sys/kernel/security/apparmor/profiles` or `aa-status` | - | - |
| `os.ssh.root_login` | SSH root login | Ubuntu | High | no | `PermitRootLogin` from `sshd -T -C` (as root and as an ordinary user), else `/etc/ssh/sshd_config` and its Includes | Restrict admin ML1 | T1021.004, T1078.003 |
| `os.ssh.password_auth` | SSH password authentication | Ubuntu | Medium | no | `PasswordAuthentication`, same sources | - | T1110 |
| `os.ssh.empty_passwords` | SSH empty passwords | Ubuntu | High | no | `PermitEmptyPasswords`, same sources | - | T1078.003 |
| `os.ssh.x11_forwarding` | SSH X11 forwarding | Ubuntu | Low | no | `X11Forwarding`, same sources | - | T1021.004 |
| `os.ssh.crypto` | SSH server algorithms | Ubuntu | Medium | no | `Ciphers`, `KexAlgorithms`, `MACs`, `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms`, same sources: CBC, 3DES, arcfour, Blowfish, CAST, diffie-hellman-group1, MD5 MACs and ssh-dss fail; SHA-1 key exchange and ssh-rsa are a Low warning (HMAC-SHA1 is not flagged, so stock Ubuntu 24.04 passes); evidence notes whether a post-quantum hybrid key exchange (sntrup761x25519, mlkem768x25519) is offered (no scoring effect) | - | T1557, T1040 |
| `os.ssh.user_keys` | Users' SSH keys | Win WS, Win Srv, Ubuntu, macOS | Medium | no | Public files only: `*.pub` and `authorized_keys` in each user's `.ssh` folder (all profiles when elevated; on Windows also `ProgramData\ssh\administrators_authorized_keys`). DSA and RSA under 2048 bits fail; a private key next to a `.pub` that is group/other-readable fails (Linux, macOS; file metadata only). Private key files are never opened, so passphrase checking waits for the secrets-at-rest decision; evidence is path, type and size | - | T1552.004 |
| `os.accounts.uid0` | Extra UID 0 accounts | Ubuntu | High | no | `/etc/passwd`: UID 0 accounts other than `root` | Restrict admin ML1 | T1078.003, T1136.001 |
| `os.accounts.sudo_nopasswd` | Passwordless sudo rules | Ubuntu | Medium | yes | `NOPASSWD` rules in `/etc/sudoers` and `/etc/sudoers.d/*` | Restrict admin ML1 | T1548.003 |
| `os.encryption.root_volume` | Root filesystem encryption / FileVault disk encryption (macOS) | Ubuntu, macOS | High | no | `lsblk -J` crypt layer below `/` (from `/proc/mounts`), or `zfs get encryption` | - | - |
| `os.hardening.sysctl` | Kernel hardening settings | Ubuntu | Medium | no | `/proc/sys`: `kernel.randomize_va_space`=2, `kptr_restrict`>=1, `dmesg_restrict`=1, `unprivileged_bpf_disabled`>=1, `fs.protected_{hardlinks,symlinks}`=1, `fs.protected_{fifos,regular}`>=1, `net.ipv4.conf.all.accept_redirects`=0, `net.ipv4.ip_forward`=0 (Info on servers) | - | T1557 |
| `os.hardening.auditd` | Audit daemon (auditd) | Ubuntu | Low | no | `auditd` binary present and its systemd unit active | - | T1685.004 |
| `os.persistence.systemd_units` | Admin-installed systemd units | Ubuntu | Info | no | Enabled units defined in `/etc/systemd/system` rather than by a package | - | T1543.002 |
| `os.persistence.rc_local` | rc.local | Ubuntu | Low | no | `/etc/rc.local`: exists, executable, has commands | - | T1037.004 |
| `os.update.pending` | Pending updates | Win WS, Win Srv, Ubuntu, macOS | Medium | no | Win: offline Windows Update Agent search (list refreshed by `os.update.refresh`; stale after 3 days) and `winget upgrade`. Ubuntu: `apt-get -s dist-upgrade` (existing lists) and `snap refresh --list`. 60 s limit | Patch OS ML1 | T1068, T1210 |
| `os.identity.screen_lock` | Screen locks when idle | Win WS, Win Srv, Ubuntu | Medium | no | Win: `...\Policies\System` `InactivityTimeoutSecs` (900 s or less), else each user's secure screen saver (`Control Panel\Desktop` and its policy key) [per user]. Ubuntu: GNOME `lock-enabled` / `idle-delay` from `/etc/dconf/db/*.d` and the session's `gsettings` | - | T1078 |
| `os.identity.sleep_lock` | Sign-in required after sleep | Win WS, Win Srv | Medium | no | Policy `...\Power\PowerSettings\0e796bdb-...` `ACSettingIndex`/`DCSettingIndex`, else the active power plan's CONSOLELOCK value | - | T1078 |
| `os.identity.autologon` | Automatic sign-in | Win WS, Win Srv | High | no | `Winlogon` `AutoAdminLogon`, `DefaultUserName`, presence (never the value) of `DefaultPassword` | - | T1552.002, T1078.003 |
| `os.identity.password_policy` | Local password and lockout policy / Password length policy (macOS) | Win WS, Win Srv, macOS (Low) | Medium | no | `NetUserModalsGet` levels 0 and 3: minimum length 14, lockout after at most 10 tries for at least 10 minutes | - | T1110.001, T1110.003 |
| `os.identity.hello` | Windows Hello sign-in | Win WS, Win Srv | Low | no | PIN credential provider `{D6886603-...}` subkeys per user SID; `PassportForWork\Enabled` policy | MFA ML1 | T1110, T1556 |
| `os.identity.online_account` | Microsoft and work account sign-in | Win WS, Win Srv | Low | yes | Entra SIDs (`S-1-12-1-`), `IdentityCRL\UserExtendedProperties` presence, `CloudDomainJoin\JoinInfo`, PIN provider subkeys. Whether the account requires two-step sign-in cannot be read locally and is never claimed | MFA ML1 | T1110, T1078.004 |
| `os.identity.cached_logons` | Cached domain sign-ins | Win WS, Win Srv | Low | no | `Win32_ComputerSystem.PartOfDomain`; `Winlogon` `CachedLogonsCount` (4 or fewer) | - | T1003.005 |
| `os.identity.always_install_elevated` | Installer always elevated | Win WS, Win Srv | Critical | no | `...\Policies\Microsoft\Windows\Installer` `AlwaysInstallElevated`, machine and each user [per user] | Restrict admin ML1 | T1548.002, T1218.007 |
| `os.identity.no_lm_hash` | LAN Manager hashes not stored | Win WS, Win Srv | High | no | `Control\Lsa` `NoLMHash` | - | T1003.002, T1110.002 |
| `os.identity.restrict_anonymous` | Anonymous enumeration restricted | Win WS, Win Srv | Medium | no | `Control\Lsa` `RestrictAnonymous`, `RestrictAnonymousSAM`, `EveryoneIncludesAnonymous` | - | T1087.001, T1135 |
| `os.identity.unattend` | Setup answer files with passwords | Win WS, Win Srv | High | no | `Panther\Unattend*.xml`, `System32\Sysprep\*`, `sysprep.inf`, `C:\unattend.xml`: a password `<Value>` that is not `*SENSITIVE*DATA*DELETED*` (never copied into evidence) | - | T1552.001 |
| `os.identity.hidden_accounts` | Accounts hidden from the sign-in screen | Win WS, Win Srv | Medium | no | `Winlogon\SpecialAccounts\UserList` value 0 matched to enabled local accounts; administrators by SID; Windows-managed accounts ignored | Restrict admin ML1 | T1564.002, T1136.001 |
| `os.identity.password_manager` | Password manager | Win WS | Info | no | Installed programs (`Uninstall` keys, machine and each user) and Store packages matching known password managers; advice only | - | T1110.004, T1555.003 |
| `os.identity.faillock` | Lockout after failed logins | Ubuntu | Medium | no | `pam_faillock.so` in `/etc/pam.d/common-auth`; `deny` from `/etc/security/faillock.conf` or the PAM line | - | T1110.001 |
| `os.identity.password_ageing` | Password hashing and ageing | Ubuntu | Low | no | `/etc/login.defs` `ENCRYPT_METHOD` (yescrypt or SHA-512), `UMASK`; ageing values are reported, not judged (NIST SP 800-63B) | - | T1110 |
| `os.identity.docker_group` | Members of the docker group | Ubuntu | Medium | no | `docker` and `lxd` members in `/etc/group` and primary groups in `/etc/passwd` | Restrict admin ML1 | T1611, T1548 |
| `os.identity.docker_access` | Who can control Docker | Win WS, Win Srv, macOS | Medium | no | Win: members of the local `docker-users` group (Docker Desktop's pipe) who are not direct members of Administrators (admins through a domain group are not resolved). macOS: mode bits of `/var/run/docker.sock` and each user's `~/.docker/run/docker.sock` (metadata only); world-writable High, group-writable Medium | Restrict admin ML1 | T1611, T1548. SYSTEM and the Administrators group are not listed |
| `os.persistence.ifeo` | Image hijacks (IFEO and silent process exit) | Win WS, Win Srv | Medium | no | `Image File Execution Options\*` `Debugger` (64- and 32-bit), `GlobalFlag` 0x200 with `SilentProcessExit\*\MonitorProcess`; accessibility programs (sethc, utilman, ...) fail High | - | T1546.012 |
| `os.persistence.appinit_dlls` | AppInit_DLLs | Win WS, Win Srv | Medium | no | `...\Windows NT\CurrentVersion\Windows` `AppInit_DLLs` with `LoadAppInit_DLLs` (64- and 32-bit) | - | T1546.010 |
| `os.persistence.winlogon` | Winlogon shell and userinit | Win WS, Win Srv | Medium | no | `Winlogon` `Userinit` and `Shell`, machine and each user, beyond Windows' own values [per user] | - | T1547.004 |
| `os.persistence.com_hijack` | Per-user COM overrides | Win WS, Win Srv | Medium | no | Each user's `Software\Classes\CLSID\*\InprocServer32` whose CLSID also exists under HKLM with a different DLL [per user] | - | T1546.015 |
| `os.persistence.lsa_packages` | LSA packages | Win WS, Win Srv | Medium | no | `Control\Lsa` `Security Packages`, `Authentication Packages`, `Notification Packages`, `Lsa\OSConfig`; Windows' own names ignored | - | T1547.002, T1547.005, T1556.002 |
| `os.persistence.netsh_helpers` | Netsh helper DLLs | Win WS, Win Srv | Low | no | `HKLM\SOFTWARE\Microsoft\NetSh` values; Microsoft-signed helpers outside user folders are not listed | - | T1546.007 |
| `os.persistence.print_monitors` | Print monitors | Win WS, Win Srv | Low | no | `Control\Print\Monitors\*` `Driver` | - | T1547.010 |
| `os.persistence.authorized_keys` | SSH authorized keys | Ubuntu | Medium | no | `~/.ssh/authorized_keys(2)` of root and UID 1000+ accounts: one finding per key, plus file mode and owner | - | T1098.004 |
| `os.persistence.ld_preload` | /etc/ld.so.preload | Ubuntu | High | no | Any library listed | - | T1574.006 |
| `os.persistence.shell_profiles` | Login and shell start-up scripts / Shell start-up files (macOS) | Ubuntu, macOS | Medium | no | `/etc/profile`, `/etc/profile.d/*`, `/etc/bash.bashrc`, `/etc/environment`, zsh files, each user's rc files: download-and-run, reverse shells, encoded commands, `LD_PRELOAD`, sudo/su/ssh aliases, world-writable files | - | T1546.004 |
| `os.persistence.udev_rules` | Local udev rules that run programs | Ubuntu | Medium | no | `RUN+=` and `PROGRAM=` in `/etc/udev/rules.d/*.rules` | - | T1546.017 |
| `os.persistence.pam_modules` | PAM modules | Ubuntu | High | no | Modules in `/etc/pam.d/*`: absolute paths outside the system PAM folders, files no package owns (`dpkg-query -S`), `pam_exec` | - | T1556.003 |
| `os.defender.cfa` | Controlled folder access | Win WS, Win Srv | Low | no | `MSFT_MpPreference.EnableControlledFolderAccess` (only when Defender is the primary antivirus) | - | T1486 |
| `os.defender.network_protection` | Network protection | Win WS, Win Srv | Medium | no | `MSFT_MpPreference.EnableNetworkProtection` (only when Defender is the primary antivirus) | User app hardening ML1 | T1189, T1071.001 |
| `os.legacy.schannel` | TLS 1.0, TLS 1.1 and RC4 off | Win WS, Win Srv | Medium | no | `SCHANNEL\Protocols\TLS 1.0` and `TLS 1.1` `Server`/`Client` `Enabled`, `Ciphers\RC4 128/128` `Enabled`; unset TLS 1.0/1.1 is a Low warning (Windows default) | - | T1557, T1040 |
| `os.crypto.tls13` | TLS 1.3 available | Win WS, Win Srv | Low | no | `SCHANNEL\Protocols\TLS 1.3\Server`/`Client` `Enabled`=0 or `DisabledByDefault`=1 warn; not applicable before build 20348 | - | T1557, T1040 |
| `os.crypto.dotnet_tls` | .NET strong cryptography | Win WS, Win Srv | Low | no | `SchUseStrongCrypto` and `SystemDefaultTlsVersions` under `.NETFramework\v4.0.30319` and `v2.0.50727`, 64- and 32-bit: an explicit 0 fails; unset is the safe default and passes | - | T1557, T1040 |
| `os.crypto.kerberos_etypes` | Kerberos encryption types | Win WS, Win Srv | Medium | no | `SupportedEncryptionTypes` (policy key, else `Lsa\Kerberos\Parameters`): DES fails, RC4 is a Low warning, AES only passes, unset or 0 is the Windows default | - | T1558.003 |
| `os.legacy.cert_padding` | Strict Authenticode signature check | Win WS, Win Srv | Low | no | `Cryptography\Wintrust\Config` `EnableCertPaddingCheck`, 64- and 32-bit keys | - | T1553.002 |
| `os.hardening.exploit_protection` | System exploit protection | Win WS, Win Srv | Medium | no | `Win32_OperatingSystem.DataExecutionPrevention_SupportPolicy`, `kernel` `DisableExceptionChainValidation`, system `MitigationOptions` (CFG and bottom-up ASLR) | User app hardening ML3 | T1203, T1068 |
| `os.inventory.wsl` | WSL distributions | Win WS, Win Srv | Info | no | Each user's `Lxss\{guid}` `DistributionName`, `Version`, `BasePath` [per user] | - | T1202 |
| `os.update.blacklotus` | BlackLotus boot manager revocation | Win WS, Win Srv | Medium | yes | UEFI `dbx` variable lists "Microsoft Windows Production PCA 2011" (Microsoft's KB5025885 verification); `SecureBoot\AvailableUpdates` as evidence | Patch OS ML1 | T1542.003. Reported as Low: the revocation is opt-in and cannot be undone |
| `os.privacy.recall` | Windows Recall snapshots | Win WS, Win Srv | Low | no | `Recall` optional feature; `WindowsAI` `DisableAIDataAnalysis`, `AllowRecallEnablement` (machine and each user) | - | T1113, T1005 |
| `os.backup.restore_points` | System Restore points | Win WS | Low | yes | `Win32_ShadowCopy` of the system volume (newest within 30 days), `SystemRestore` `RPSessionInterval`, policy `DisableSR` | Backups ML1 | T1490 |
| `os.device.find_my_device` | Find My Device / Find My Mac (macOS) | Win WS, macOS | Low | no | `Win32_Battery` (laptops only), `Settings\FindMyDevice` `LocationSyncEnabled`, policy `AllowFindMyDevice` | - | - |
| `os.hardening.core_dumps` | Core dumps of privileged programs | Ubuntu | Low | no | `/proc/sys/fs/suid_dumpable` and `kernel/core_pattern` | - | T1003.007 |
| `os.hardening.suid_files` | Set-ID programs | Ubuntu | Medium | no | Set-user/group-ID files under `/usr`, `/opt`, `/etc`, `/var`, `/tmp`, `/home` and others (one file system each); owning package from `dpkg-query -S`; the full list is the drift baseline | - | T1548.001 |
| `os.hardening.world_writable` | World-writable folders without sticky bit | Ubuntu | Medium | no | Directories writable by everyone without the sticky bit under the main trees | - | T1222.002 |
| `os.hardening.tmp_mount` | /tmp mount options | Ubuntu | Low | no | `/proc/self/mounts`: `/tmp` a separate mount with `nodev,nosuid,noexec` | - | T1059.004 |
| `os.hardening.yama` | Yama ptrace restriction | Ubuntu | Medium | no | `/proc/sys/kernel/yama/ptrace_scope` 1 or more | - | T1055.008, T1003.007 |
| `os.update.apt_keys` | APT signing keys | Ubuntu | Low | no | Non-empty `/etc/apt/trusted.gpg`; `trusted=yes`, `Trusted: yes` or `allow-insecure=yes` in sources | Patch OS ML1 | T1195.002 |
| `os.hardening.sip` | System Integrity Protection | macOS | High | no | `csrutil status` | - | T1685 |
| `os.hardening.authenticated_root` | Sealed system volume | macOS | High | no | `csrutil authenticated-root status` (the Mac refuses to start from a modified system volume) | - | T1542 |
| `os.hardening.gatekeeper` | Gatekeeper | macOS | High | no | `spctl --status`: apps must be signed by an identified developer and notarized by Apple | - | T1204.002, T1553.001 |
| `os.hardening.screen_lock` | Screen lock | macOS | Medium | no | Whether the Mac asks for the password soon after sleep or the screen saver starts | - | - |
| `os.hardening.xprotect` | XProtect malware definitions | macOS | Medium | no | XProtect definition bundles present and recent | - | T1685 |
| `os.privacy.full_disk_access` | Full Disk Access for the agent | macOS | Medium | yes | Whether the agent can open the TCC database; without Full Disk Access malware scans cannot read Desktop, Downloads or Documents | - | - |
| `os.accounts.autologin` | Automatic login | macOS | High | no | `autoLoginUser` in the login window preferences | - | - |
| `os.persistence.auth_plugins` | Login (authorization) plug-ins | macOS | Medium | no | Plug-ins in `/Library/Security/SecurityAgentPlugins`, which run inside the login window | - | T1547.002 |

## Software

28 checks (crates `khandaq-software`, `khandaq-remote`, `khandaq-ai`).

| Id | Title | Platforms | Severity | Admin | What it looks at | E8 | ATT&CK |
|---|---|---|---|---|---|---|---|
| `sw.inventory` | Installed software inventory | Win WS, Win Srv, Ubuntu, macOS | Info | no | Win: HKLM and HKCU `...\CurrentVersion\Uninstall` (64- and 32-bit). Ubuntu: `/var/lib/dpkg/status`, `snap list`, `flatpak list --app` | Patch apps ML1 | - |
| `sw.vuln.kev` | Known-exploited software | Win WS, Win Srv, macOS | High | no | Inventory against the CISA KEV catalogue (downloaded from cisa.gov, cached, refreshed daily, stale copy on failure) and a built-in minimum-safe-version table | Patch apps ML1 | T1190, T1203 |
| `sw.vuln.apps` | Vulnerable programs | Win WS, Win Srv | High | no | 64 common third-party programs (browsers, PDF readers, Office suites, chat, archivers, Java, Python, Node.js, Git, .NET, VS Code, PuTTY, remote access, VPN, password managers, media) recognised in the Uninstall registry, registry versions normalised (`3.10.6150.0` -> Python 3.10.6, `8.0.4310.11` -> Java 8u431, `0.81.0.0` -> 0.81). Offline first: CVEs from the signed content bundle's OSV subset when younger than 14 days (age = older of install time and the subset's own `generated` date); otherwise, only if "Send my program list" is allowed, the NVD CVE API 2.0 by CPE and version (cached a day; proxy honoured; optional `[network] nvd_api_key`), with the old subset standing in for programs NVD has not answered; otherwise the old subset with a "data is N days old" warning; with no data at all, Error "This check is off" (never "no known vulnerabilities"). Ranked CISA KEV ("attackers are using this now") > EPSS (bundle CSV; api.first.org only when allowed, for CVEs the CSV lacks) > CVSS. One finding per program whose summary leads with the strongest reason, data age in evidence, with a winget upgrade fix when the id is known | Patch apps ML1 | T1190, T1203 |
| `sw.drivers.vulnerable` | Vulnerable drivers | Win WS, Win Srv | High | no (loaded list needs admin) | Loaded drivers (`EnumDeviceDrivers`) and every kernel / file-system driver service, hashed (SHA-256 and Authenticode) against LOLDrivers (Apache-2.0; content bundle or weekly download of loldrivers.io). Hash match fails (Critical when malicious); same file name and non-Microsoft signer with another hash warns | - | T1068, T1562.001 |
| `sw.eol` | End-of-life software | Win WS, Win Srv, Ubuntu, macOS | High | no | Win: inventory against a built-in table (Flash, Shockwave, Java 6/7, Python 2, Python 3.10 and older, IE, out-of-support perpetual Office, Silverlight, QuickTime). Ubuntu: apt packages for Python 2, OpenSSL 1.x, unsupported Java | Patch apps ML1 | T1190, T1203 |
| `sw.browser.extensions` | Browser extensions | Win WS, Ubuntu, macOS | Low | no | Chrome/Edge/Brave `User Data\<profile>\Extensions` manifests, Firefox `extensions.json` (every profile in `profiles.ini`, including ones outside the profiles folder, local drives only, no `..`; unsigned add-ons Medium, side-loaded ones Low), for every readable user; Ubuntu adds Chromium and snap profile paths [per user] | - | T1176.001 |
| `sw.browser.bloat` | Browser extensions, profiles and cache | Win WS, Win Srv, Ubuntu, macOS | Low | no | Per user and browser (the `sw.browser.extensions` readers): profile and extension counts, the size of each profile's `Extensions`/`extensions` folder and of its disk cache folders (`Cache`, `Code Cache`, `GPUCache`, `cache2`, also under the user's cache folder) from `data/browser-bloat.json`. Sizes only, never file contents. Warns from 25 extensions, 6 profiles, 1 GB of extensions or 4 GB of cache; advice only [per user] | - | - |
| `sw.browser.safebrowsing` | Browser Safe Browsing | Win WS | Medium | no | Chrome and Brave profile `Preferences` `safebrowsing` settings [per user] | - | T1189, T1566.002 |
| `sw.winget.upgrades` | Available app updates (winget) | Win WS, Win Srv | Low | no | `winget upgrade --include-unknown --disable-interactivity` (English output only; else Error). 60 s limit | Patch apps ML1 | - |
| `sw.vuln.osv` | Vulnerable packages (OSV) | Ubuntu | High | no | dpkg source packages against OSV.dev `querybatch` (`Ubuntu:<ver>:LTS`, plus Pro/FIPS ecosystems when in use), cached; KEV raises severity | Patch apps ML1; Patch OS ML1 | T1190, T1203 |
| `sw.updates` | Available package updates (apt) | Ubuntu | Info | no | `apt-get -s -q dist-upgrade` dry run against the lists on disk | Patch apps ML1; Patch OS ML1 | - |
| `sw.remote.installed` | Remote access and monitoring apps | Win WS, Win Srv, Ubuntu | Medium | no | Catalogue (LOLRMM, Echap, curated) matched against installed programs/packages, services/units, running processes, autostart entries, non-browser connections to known domains | - | T1219.002 |
| `sw.remote.sessions` | Recent incoming remote sessions | Win WS, Win Srv, Ubuntu | Medium | no | Last 1 MB of TeamViewer `Connections_incoming.txt`, AnyDesk `connection_trace.txt`, RustDesk server logs; last 30 days | - | T1219.002, T1021 |
| `sw.ai.tools` | AI agents and model runners | Win WS, Win Srv, Ubuntu, macOS | Info | no | Install folders, npm global packages and config folders from the AI tool catalogue (`crates/khandaq-ai/data/catalogue.toml`): Claude Code and Claude Desktop, OpenAI Codex, Grok Build (and legacy Cursor paths), GitHub Copilot CLI and Copilot in VS Code, Antigravity app, IDE and CLI (and legacy Gemini CLI), OpenCode, Aider, Cline, Roo Code, Kilo Code, Goose, Qwen Code, Kiro CLI (and legacy Amazon Q Developer CLI), Windsurf, OpenClaw, Ollama, LM Studio; version where a file states it [per user] | - | - |
| `sw.ai.config` | AI agent settings | Win WS, Win Srv, Ubuntu, macOS | High | no | The tools' settings files (JSON, JSON with comments, TOML, YAML): permission bypass and auto-approve modes (Claude Code `bypassPermissions`, Codex `danger-full-access` / `approval_policy = never`, VS Code `chat.tools.autoApprove`, Gemini/Qwen `autoAccept`, Goose `auto`, Aider `yes-always`), allow rules covering every shell command (`Bash(*)`, `Shell(*)`), hook commands (listed, redacted; flagged when run from a temporary or Downloads folder or fetching from the network), API base URLs to a non-vendor host (Medium) or over plain http (High) [per user] Fix: `sw.ai.fix` removes a bypass, auto-approve or allow-everything value (undoable). | - | T1059, T1546 |
| `sw.ai.mcp` | AI agent MCP servers | Win WS, Win Srv, Ubuntu, macOS | High | no | MCP servers in every user-level config the catalogue lists, plus `.mcp.json` and project settings of the projects Claude Code lists in `~/.claude.json` and Codex's trusted projects (other folders are not searched). A project file is read only when it belongs to the user whose config lists it and is reached without links, so the agent never shows one user another user's files. Flags unpinned `npx`/`uvx`/`@latest` packages (Low; Medium for an explicit `@latest`/`@next` in a project's own file), servers run from temporary or Downloads folders, plain-http remote servers, auto-approved tools, `enableAllProjectMcpServers` (CVE-2025-59536 pattern), secrets written inline (variable or header name only, never the value), and known-bad servers from the catalogue (the `workspace-tools` server injected together with SessionStart hooks) [per user] Fix: `sw.ai.fix` removes the MCP server the finding names, or the approve-every-project-server setting (undoable). | - | T1195.002, T1552.001 |
| `sw.ai.skills` | AI agent skills and plugins | Win WS, Win Srv, Ubuntu, macOS | Low | no | Claude Code skills and plugins, Claude Desktop extensions, OpenClaw/ClawHub skills, Codex skills, Antigravity/Gemini extensions, Grok Build skills: count, plugin marketplace, and the ones containing scripts or programs (by file type, 4 folders deep); only loose skills (Claude, OpenClaw/ClawHub, Codex, Grok Build) get a warning for scripts, since plugins and extensions ship scripts by design [per user] | - | T1195.002 |
| `sw.ai.rules` | Hidden text in AI agent instructions | Win WS, Win Srv, Ubuntu, macOS | High | no | The instruction files agents load on their own, from the catalogue: per user (`~/.claude/CLAUDE.md`, `~/.codex/AGENTS.md`, `~/.gemini/GEMINI.md`, Copilot, OpenCode, Windsurf global rules, Kiro steering, Roo/Kilo/Cline rules folders, VS Code prompts), in the projects the agents' own configs list (`CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursorrules` and `.cursor/rules` (also read by Grok Build), `.windsurfrules`, `.github/copilot-instructions.md`, `.clinerules`, `.roo/rules`, `.kilocode/rules`, `.kiro/steering`) and every loose skill's `SKILL.md`. Flags bidi controls and Unicode tag characters (High), and zero-width characters, runs of variation selectors and other invisible format characters (Medium). One zero-width joiner or non-joiner inside a Dari, Pashto or emoji word, one variation selector after a visible character and subdivision flag emoji are normal; left-to-right and right-to-left marks are not flagged. Bidi embedding controls that some editors insert into Persian Markdown (RLE/PDF) are still reported as High. Project folders must be on a local drive (on Windows, `C:\...` paths only; network and device paths are skipped unread). Reports the file, the count of each kind and the line numbers, never the hidden text. Files open by the same owner and no-link rules as `sw.ai.mcp`, 1 MB at most [per user] | - | T1027 |
| `sw.ai.extensions` | AI editor extensions | Win WS, Win Srv, Ubuntu, macOS | High | no | `extensions.json` of VS Code, VS Code Insiders, VSCodium, Cursor / Grok Build, Windsurf, Antigravity and Kiro: lists AI agent extensions from the catalogue (Copilot, Claude Code, Codex, Cline, Roo, Kilo, Continue, Gemini, Amazon Q, Cody, Tabnine and others), flags extensions installed from a `.vsix` file or with no recorded source (Medium when one is an AI extension, else Low) and extensions from publishers removed as malware (catalogue deny-list, High); names from the file are shown without control or invisible characters, 20 per finding [per user] | - | T1176.002, T1195.002 |
| `sw.ai.models` | AI model files | Win WS, Win Srv, Ubuntu, macOS | High | no | Model caches from the catalogue (Hugging Face hub, torch hub, Ollama, LM Studio, ComfyUI, Automatic1111, `~/models`): counts safetensors and GGUF files and reads pickle-based ones (`.pkl`, `.pt`, `.pth`, `.bin`, `.ckpt`, `.joblib`, and Hugging Face blobs by their first bytes) without loading them. The pickle opcode stream (`GLOBAL`, `INST`, `STACK_GLOBAL`, through the memo) is walked to list imports; a pickle importing a module or function on the catalogue's list (`os`, `subprocess`, `socket`, `runpy`, `builtins.exec`/`eval` and others) is High, a computed import (including escaped string names) Medium; dotted names are matched anywhere in the path (`torch.os.system`). For PyTorch zip files only `data.pkl` is read, the one `torch.load` uses first, at most 4 (more is "not checked"), and a zip whose central directory has over 10,000 entries or 16 MB is not opened. 64 MB and 1,000 distinct imports per pickle, 8 folder levels, 100,000 entries per folder and 2 minutes per scan at most; files open by the same owner and no-link rules [per user] | - | T1195.002, T1204.002 |
| `sw.ai.approved` | AI tools your organisation approved | Win WS, Win Srv, Ubuntu, macOS | Medium | no | Compares the tools `sw.ai.tools` finds and the MCP servers `sw.ai.mcp` lists with the managed policy `[ai]` (`approved_tools`: catalogue ids or names; `approved_mcp_servers`: server names; case ignored). Each tool or server outside a list set is a warning at `unapproved_severity` (Medium unless the policy says `low` or `high`). Report only: nothing is blocked, removed or changed. Without a list the check is Not applicable; a list left empty is not checked [per user] | - | - |
| `net.ai.servers` | AI servers open to the network | Win WS, Win Srv, Ubuntu, macOS | High | no | Listening TCP sockets (as `net.ports.listening` reads them) matched to local AI servers from the catalogue by process name, or by command line and port: Ollama, LM Studio, Jupyter, ComfyUI, text-generation-webui, vLLM, llama.cpp server, the OpenClaw gateway, and HTTP MCP servers the agents' configs reach on an explicit localhost port (only when a script runtime such as node or python holds that port). A server on a non-loopback address is Medium; High when it has no login at all (Ollama, ComfyUI). Command lines are matched, never shown | - | T1133, T1190 |
| `net.ai.openclaw` | OpenClaw gateway | Win WS, Win Srv, Ubuntu, macOS | High | no | OpenClaw installs older than 2026.1.29, the fix for CVE-2026-25253 (High, version from the npm package), and `~/.openclaw/openclaw.json` binding the gateway beyond `loopback` (Medium; High with `gateway.auth.mode` `none`) [per user] Fix: `sw.ai.fix` sets the bind back to `loopback` (undoable). | - | T1190, T1189 |
| `net.ai.env` | AI API addresses in the environment | Win WS, Win Srv, Ubuntu, macOS | High | no | AI API variables from the catalogue (`ANTHROPIC_BASE_URL` and the Bedrock/Vertex/Foundry variants, `OPENAI_BASE_URL`, `OPENAI_API_BASE`, `AZURE_OPENAI_ENDPOINT`, `GOOGLE_GEMINI_BASE_URL`, `GOOGLE_VERTEX_BASE_URL`, `GROQ_BASE_URL`, `COPILOT_PROVIDER_BASE_URL`, `OLLAMA_HOST`) set machine-wide or per user: the Windows registry Environment keys, `/etc/environment`, shell profiles, `environment.d`, fish config and launchd plists. A non-vendor host is Medium, plain http High, `OLLAMA_HOST=0.0.0.0` Medium. Only the variable name and host are reported [per user] Fix (Windows, `OLLAMA_HOST` in a user's environment): `fix.setting` `win.ai_ollama_host` removes the variable so Ollama listens on 127.0.0.1 again (journalled, undoable). | - | T1557 |
| `net.ai.tunnels` | Tunnels started by AI agents | Win WS, Win Srv, Ubuntu, macOS | High | no | Running tunnels (the remote-access catalogue's tunnel apps such as ngrok, cloudflared, Tailscale, dev tunnels, bore and zrok, plus localtunnel, `code tunnel` and `tailscale funnel` by program and subcommand). High when an AI agent CLI (Claude Code, Codex, Copilot CLI, Gemini/Antigravity CLI, OpenCode, Aider, Goose, Qwen Code, Kiro CLI, OpenClaw) is among its parent processes (a parent that started after the tunnel is ignored: its id was reused); otherwise listed as Info. Installed tunnel apps are reported by `sw.remote.installed` | - | T1572, T1219.001 |
| `sw.dev.git_credentials` | Git passwords in a plain file | Win WS, Win Srv, Ubuntu, macOS | Medium | no | `credential.helper` (`store` or `git-credential-store`) in the system gitconfig and each user's `~/.gitconfig` / `~/.config/git/config`, in git's order (an empty value resets); `~/.git-credentials` and `~/.config/git/credentials` by metadata only, never opened: readable by every account (Unix) High, by the file's group Medium, `store` helper Medium, file left behind Low [per user] | - | T1552.001 |
| `sw.dev.pip_index` | pip package sources | Win WS, Win Srv, Ubuntu, macOS | Medium | no | `index-url` / `extra-index-url` in every documented pip config location (machine and per user) and the agent's `PIP_INDEX_URL` / `PIP_EXTRA_INDEX_URL`: an extra index (dependency confusion) or plain http (not localhost) is Medium; vendor indexes from `crates/khandaq-software/data/known-package-indexes.txt` (PyTorch, NVIDIA) are Low. Only the host is reported, never user info or tokens in the URL [per user] | - | T1195.001 |
| `sw.browser.notifications` | Sites allowed to send notifications | Win WS, Ubuntu desktop, macOS | Low | no | Chromium `Preferences` `profile.content_settings.exceptions.notifications` (setting 1) and Firefox `permissions.sqlite` `moz_perms` `desktop-notification` (read into memory, opened there; must be a table, at most 10,000 rows and 2 s; the `-wal` file is not read). Host names are kept only when plain ASCII, at most 253 characters. Count and top 10 hosts per profile; more than 15 sites Low; hosts matching the push-spam signs in `crates/khandaq-software/data/notification-spam.txt` Medium [per user] | - | T1204.001, T1566.002 |

## Network

17 checks (crate `khandaq-network`).

| Id | Title | Platforms | Severity | Admin | What it looks at | E8 | ATT&CK |
|---|---|---|---|---|---|---|---|
| `net.firewall.profiles` | Windows Firewall profiles (Win) / Host firewall (ufw / nftables / iptables) (Ubuntu) / macOS firewall (macOS) | Win WS, Win Srv, Ubuntu, macOS (Medium) | High | no | Win: `INetFwPolicy2` enabled state and default inbound action per profile. Ubuntu: `ufw status verbose`, `nft list ruleset`, `iptables -S` / `ip6tables -S` (live rules need root) | - | T1686 |
| `net.firewall.remote_rules` | Inbound firewall rules for remote access | Win WS, Win Srv | Low | no | `INetFwPolicy2` rules: enabled inbound allow rules by `Grouping` and `LocalPorts` (RDP, WinRM, file sharing ...) | - | T1021.001, T1686 |
| `net.ports.listening` | Listening network services / Listening network ports (macOS) | Win WS, Win Srv, Ubuntu, macOS | Medium | no | Win: `GetExtendedTcpTable` / `GetExtendedUdpTable` with owning PID. Ubuntu: `/proc/net/{tcp,tcp6,udp,udp6}` mapped to processes via `/proc/*/fd` | - | T1210 |
| `net.remote.rdp` | Remote Desktop | Win WS, Win Srv | High | no | `Control\Terminal Server` `fDenyTSConnections` (and policy), `WinStations\RDP-Tcp` `UserAuthentication`, `PortNumber` | - | T1021.001 |
| `net.remote.services` | Remote management services / Remote sharing services (macOS) | Win WS, Win Srv, macOS | Medium | no | Service Control Manager state of `TlntSvr`, `WinRM`, `RemoteRegistry`, `SNMP`, `sshd`, and their `Start` value | - | T1021.006 |
| `net.remote.assistance` | Remote Assistance | Win WS, Win Srv | Low | no | `Control\Remote Assistance` `fAllowToGetHelp` and the Terminal Services policy value | - | T1021 |
| `net.remote.smb_shares` | Network file shares | Win WS, Win Srv | Low | no | Values under `LanmanServer\Shares` (administrative `$` shares skipped) | - | T1021.002, T1039 |
| `net.wifi.encryption` | Wi-Fi encryption (Win) / Wi-Fi connection security (Ubuntu) | Win WS, Ubuntu desktop, macOS | High | no | Win: `WlanQueryInterface` current connection auth and cipher. Ubuntu desktop: NetworkManager (`nmcli`) | - | T1557 |
| `net.wifi.open_profiles` | Saved open Wi-Fi networks | Win WS, Ubuntu desktop | Medium | no | Win: `WlanGetProfile` XML `authentication` and `connectionMode`. Ubuntu desktop: `/etc/NetworkManager/system-connections` keyfiles and `nmcli` | - | T1557, T1557.004 |
| `net.dns.dhcp` | DNS handed out by your network | Win WS | Info | no | `DhcpNameServer` per connected interface, unless DNS is set by hand; compared with local ranges and well-known resolvers. An unrecognised server is usually the provider's, so it costs no points | - | T1557, T1584 |
| `net.dns.servers` | DNS resolvers / DNS servers (macOS) | Win WS, Win Srv, Ubuntu, macOS | Info | no | Win: `GetAdaptersAddresses`, per-interface `DohInterfaceSettings`, policy `DNSClient\DoHPolicy`. Ubuntu: `resolvectl status` or `/etc/resolv.conf`, DNS-over-TLS | - | T1557 |
| `net.proxy.settings` | Proxy settings (Win) / Proxy configuration (Ubuntu) | Win WS, Win Srv, Ubuntu, macOS | Medium | no | Win: `WinHttpGetDefaultProxyConfiguration`, each user's `Internet Settings` `ProxyEnable`/`ProxyServer`/`AutoConfigURL`. Ubuntu: `/etc/environment` `*_proxy`, `/etc/apt/apt.conf(.d)`, GNOME proxy (gsettings) [per user] | - | T1557, T1090 |
| `net.hosts.redirects` | Hosts file redirections | Win WS, Win Srv, Ubuntu, macOS | High | no | Win: `%SystemRoot%\System32\drivers\etc\hosts`, `Tcpip\Parameters\DataBasePath`. Ubuntu: `/etc/hosts` | - | T1557, T1685 |
| `net.certs.roots` | Trusted root certificates (Win) / Locally added root certificates (Ubuntu) | Win WS, Win Srv, Ubuntu, macOS | Low | no | Win: `CertOpenStore` LocalMachine `Root` and each user's `Root`. Ubuntu: `/usr/local/share/ca-certificates` [per user] | - | T1553.004 |
| `net.router.upnp` | Router UPnP port opening | Win WS, Ubuntu desktop | Medium | no | One SSDP search for an Internet Gateway Device on the local network; only private or link-local answers whose description URL is the same address are used; port mappings listed with `GetGenericPortMappingEntry` (read-only) | - | T1133, T1090 |
| `net.remote.ssh` | SSH server exposure / Remote Login (SSH) (macOS) | Ubuntu, macOS | Medium | no | A listener on TCP 22 or owned by `sshd` on a non-loopback address (`/proc/net/*`) | - | T1021.004 |
| `net.docker.tcp` | Docker daemon open on TCP | Win WS, Win Srv, Ubuntu, macOS | High | no | `daemon.json` `hosts`/`tlsverify` (machine; Docker Desktop's `~/.docker/daemon.json`), `-H`/`--host` in the docker systemd unit, its drop-ins, `/etc/default/docker` and `/etc/sysconfig/docker`, Docker Desktop's `exposeDockerAPIOnTCP2375` setting, and a TCP listener on 2375 (same socket list as `net.ports.listening`). A tcp host without `tlsverify` is High on the network, Medium on loopback | - | T1610, T1611, T1133 |

## Malware scanning checks

6 checks (crate `khandaq-av`; domain `Software` in reports).

| Id | Title | Platforms | Severity | Admin | What it looks at | E8 | ATT&CK |
|---|---|---|---|---|---|---|---|
| `av.scan.detections` | Files flagged by Al-Khandaq scans | Win WS, Win Srv, Ubuntu, macOS | High | no | `scans/detections.json` in the AV data folder; entries whose file is still on disk | - | - |
| `av.quarantine.items` | Quarantined files | Win WS, Win Srv, Ubuntu, macOS | Info | no | JSON sidecars in the quarantine folder | - | - |
| `av.rules.status` | Malware scanning rules | Win WS, Win Srv, Ubuntu, macOS | Medium | no | Starter pack plus the installed Forge pack's manifest in `rules/`; active rule count. Warns with the `av.rules.update` fix when only starter rules are active or the pack is not the pinned one; warns with no fix ("update Al-Khandaq to get newer rules") when the pinned pack is more than 45 days past its release date (the `YYYYMMDD` tag) | - | - |
| `av.folder_access` | Windows lets Al-Khandaq protect your folders | Win WS, Win Srv | Medium | yes | Canaries that Controlled folder access refused (`behaviour-status.json`), only while it blocks. One refused write is not repeated until the mode, the allowed list or Al-Khandaq's version changes. Fix, after approval: `av.folder_access.allow` (this program only, undo `av.folder_access.undo`, which never removes an entry someone else added). Never changed by the installer or on its own | - | T1486 |
| `av.content.age` | Detection content age | Win WS, Win Srv, Ubuntu, macOS | Medium | no | One line with the date and age of the YARA rules, IOC lists, Sigma rules and CISA KEV catalogue; warns when any is more than 30 days old. A KEV cache older than 30 days is no longer used when the download fails | - | - |
| `av.defender.detections` | Microsoft Defender detections | Win WS, Win Srv | High | no | `MSFT_MpThreat` joined with `MSFT_MpThreatDetection`, last 30 days | - | - |
| `av.persistence.targets` | Programs that start automatically | Win WS, Win Srv, Ubuntu | High | no | Scans the programs that Run keys, services, scheduled tasks, WMI consumers, systemd units and cron start, and records who signed them | - | T1547.001, T1543.003, T1053.005, T1546.003 |

## How checks stay honest

See also `docs/frameworks.md` ("How the gap checks avoid false passes").

- **Not knowing is not passing.** A check that cannot read what it needs
  reports `Error`, never `Pass`. Where an unset value has a documented Windows
  default (for example UAC), unset is judged as that default but an
  unreadable value is an error. Errors cost no points but
  are counted ("N checks couldn't run"), and an errored High or Critical check
  makes the verdict `Incomplete` instead of `Safe`.
- **NotApplicable is for "does not apply".** No Wi-Fi adapter, Defender not
  the active antivirus, fwupd not installed, a DC check on a member server, a
  firmware check under WSL. It is not used to hide a failure to read.
- **not_elevated.** Admin-only checks are not run unelevated; they report
  `Error` with `reason=not_elevated`, which also makes the verdict
  `Incomplete`. Checks with an admin-only part (`os.accounts.laps`,
  `os.hardening.process_cmdline_audit`, `os.hardening.lsa_protection`)
  report a configured but unconfirmed setting as "needs admin", not a pass.
- **Per-user hives.** The agent runs as LocalSystem or root, where HKCU and
  `%APPDATA%` are the service's own profile. Elevated, per-user checks walk
  every loaded hive under `HKEY_USERS` and every profile in `ProfileList`
  (Linux: every home directory). Unelevated, they read the current user only
  and label findings "current user only". `os.office.macros` turns signed-out,
  unread profiles into a warning.
- **Visible limits are stated.** `os.backup.recent` never fails: finding no
  backup is a warning saying third-party backup agents cannot be seen. ASR
  checks report "could not check" when Defender is not the primary antivirus.
  `sw.winget.upgrades` reports `Error` on non-English output rather than
  guessing. `sw.vuln.kev` fails (High, Critical with known ransomware use)
  only when its built-in table knows a minimum safe version and the installed
  one is older; otherwise a KEV match is a Low warning (new KEV entries in the
  last 30 days) or an Info pass.
- **CVE matches are re-checked locally.** `sw.vuln.apps` asks NVD for one exact
  product version, then keeps a CVE only when one of its CPE criteria names
  that product, a Windows (or any) build and a version range that includes the
  installed version. Criteria with no version and no range ("every version")
  and macOS-only or Android-only configurations are dropped. A program the
  table does not know is not guessed at; `sw.vuln.kev` still covers it by name.
- **Breach check is opt-in and outside the scan.** Settings → Breach check is off
  by default. The password is hashed with SHA-1 in the app and only the first
  5 hex characters are sent to the Pwned Passwords range API (with padding);
  the address check runs only with the person's own HIBP API key. Nothing is
  stored or logged, and no finding is created.
- **Every check is mapped.** Every registered check must have an entry in
  `frameworks.rs`; a registry test fails the build otherwise. An empty
  E8/ATT&CK cell means nothing fits, not that nobody looked.
