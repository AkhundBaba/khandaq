# khandaq-agent and khandaq-tray

Al-Khandaq runs as two processes.

```
 LocalSystem service (session 0)                 per-user, at logon (HKLM Run)
 ┌──────────────────────────────┐   \\.\pipe\khandaq   ┌────────────────────────┐
 │ khandaq-agent                │ <─────────────────── │ khandaq-tray           │
 │  scheduler ─ run_checks()    │   "status"           │  tray icon (verdict)   │
 │  merge latest run per check  │   "scan-now"         │  menu: status, scan,   │
 │  state\latest.json (atomic)  │ ───────────────────> │   report, quit         │
 │  khandaq.db (SQLite history) │   one JSON line      │  toasts (de-duplicated)│
 │  logs\agent.YYYY-MM-DD.log   │                      │  %LOCALAPPDATA%\Al-Khandaq│
 └──────────────────────────────┘                      └────────────────────────┘
```

A SYSTEM service cannot show toasts or tray icons in a user's session, so the
UI lives in a small per-user process.

On Ubuntu (22.04 to 26.04, desktop and server; the packages need glibc 2.34) the same split applies: the
agent is a root systemd service (`khandaq-agent.service`) that serves
`/run/khandaq/khandaq.sock`, and `khandaq-tray` is a per-user desktop notifier
started by XDG autostart. Servers usually have nobody at a desktop, so the
agent can also POST alerts to a webhook (off by default, works on Windows too).

| | Windows | Linux |
|---|---|---|
| State, `khandaq.db` | `%ProgramData%\Al-Khandaq` | `/var/lib/khandaq` |
| Logs | `%ProgramData%\Al-Khandaq\logs` | `/var/log/khandaq` (and the journal) |
| Cache | `%ProgramData%\Al-Khandaq\cache` | `/var/cache/khandaq` |
| Config | `agent.toml` next to `khandaq-agent.exe` (`%ProgramFiles%\Al-Khandaq`) | `/etc/khandaq/agent.toml` |
| IPC | `\\.\pipe\khandaq` | `/run/khandaq/khandaq.sock` |
| Service | SCM, LocalSystem | systemd, root |
| User UI | tray icon + toasts | D-Bus notifications |
| Autostart | HKLM Run key, written by the MSI (`--install-autostart` adds an HKCU one) | `/etc/xdg/autostart/khandaq-tray.desktop` from the package, or `~/.config/autostart/khandaq-tray.desktop` |

`run --console --data-dir DIR` keeps everything under `DIR` on both platforms.

## Agent

- **Scheduler** (`scheduler.rs`): every check starts due, so startup is a full
  scan. After a check runs it is due again `CheckMeta.interval` later (minimum
  60 s). When anything is due, checks due within the next 30 s join the same
  batch. "Scan now" makes every check due, and repeat requests within 30 s are
  ignored. The loop sleeps until the next due time, but never more than 5
  minutes, so clock jumps after sleep or resume correct themselves.
- **Latest report** (`state.rs`): the agent keeps the newest `CheckRun` of
  each check and recomputes the score over all of them after every batch. It
  writes `state\latest.json` as `latest.json.tmp`, syncs it, then renames it
  over the old file. `started_at` and `duration_ms` describe the batch that
  produced the report.
- **History** (`history.rs`, `khandaq.db`): one `runs` row per batch (kind,
  merged score and verdict, counts) and one `findings` row per finding from
  the checks that actually ran. `new_problems(run_id)` returns Fail and Warn
  findings that the same check did not report in its previous run. Runs older
  than 90 days are pruned.
- **Logging**: `tracing` writes to `logs\agent.YYYY-MM-DD.log`, rotated daily
  and keeping 14 files. Console mode also logs to stderr. Set the filter with
  `KHANDAQ_LOG`, which defaults to `info`.
- **Data directory hardening** (`paths.rs`): only SYSTEM and Administrators
  (root on Linux) have any access to the data; users get nothing on disk and
  read everything over IPC. Before writing anything, an elevated agent keeps
  the data folder only if it is provably its own: on Windows a real folder
  owned by SYSTEM or Administrators that holds the `.khandaq-install-id`
  marker (this installation's random id, also kept in a SYSTEM-only registry
  key); on Linux a root-owned directory nobody else can write. Anything else
  (a link, someone else's folder, an administrators' folder without the
  marker) is moved aside to `<folder>.untrusted-<random>` and a fresh folder is
  created. Links, hard links and entries owned by others inside it are moved
  aside too. Then everything gets SYSTEM (or Administrators) as owner and a
  protected DACL of SYSTEM and Administrators full control; on Linux
  `root:root`, directories 0750, no group-write or other access on files. If
  another process holds the folder open, the agent refuses to start.
- **Shutdown on Linux** (`signals.rs`): SIGTERM (systemd stop) and SIGINT
  (Ctrl+C) stop the loop after the current batch; the socket is removed. A
  second signal exits at once.

- **Agent records** (`store.rs`, also in `khandaq.db`): the `events`,
  `audit_log` and `acceptances` tables described below.

### Registry

`registry.rs` has one function per kind: `checks()`, `actions()`,
`monitors()` and `policies()`, each concatenating the crates' lists. `collect`
drops whatever does not target this platform (`Targets`). Feature crates are
added at the lines marked `MERGE POINT`, e.g.
`actions.extend(khandaq_patch::actions())` or
`monitors.extend(khandaq_av::monitors())`. Checks, actions and monitors are
registered from the feature crates (patch, devices, remote, av; the expert
profile actions live in the agent's own `profiles.rs`). No automatic policy is
registered yet. `--features demo` adds a harmless `demo.state` check,
`demo.noop` action and `demo.ticker` monitor for trying the paths end to end.
Never ship that feature.

### Actions (`actions.rs`)

- `plan_action` calls `Action::plan` (read-only) and keeps the plan for
  10 minutes under a random 128-bit `plan_id` (32 lowercase hex digits; at most
  256 plans are kept). It returns `PlannedAction`.
- `apply_action` accepts only a plan id the agent issued that has not expired.
  Each id works once. The agent writes an `audit_log` row (`state = running`)
  *before* anything changes, runs `Action::apply` on its own thread with
  progress and cancellation, and returns a `run_id`. One run per action at a
  time.
- `action_status` and `cancel_action` (the action checks for cancellation
  between items). Finished runs stay queryable for an hour.
- When a run ends, its outcome completes the audit row, with `approved_by`
  set to the verified approver whatever the action wrote. Runs still marked
  `running` when the agent stopped are closed as failed at the next start.
  Nothing is deleted from `audit_log` automatically.
- After a run, every check whose latest findings name the action in
  `Finding::fix` is rescanned (history kind `action`).
- Actions run inside the agent, so as SYSTEM or root under the service. An
  action with `requires_admin` is refused when the agent is not elevated.

### Monitors (`monitors.rs`)

- Each monitor runs on its own thread with a `StopToken`. If `run` returns
  (an error, a panic, or a return without a stop) it restarts after 2 s,
  doubling up to 5 minutes; a run that lasted 5 minutes resets the backoff.
  Monitors that need admin rights are skipped when the agent is not elevated.
- Every event passes a per-monitor token bucket (burst 20, then one per 3 s)
  and a bounded queue (1,024) to one processor thread. Dropped events are
  logged with a count, so a noisy monitor cannot crowd out the others.
- The processor stores events in `events` (pruned to 30 days and 10,000
  rows), adds Fail and Warn events to the status's `new_problems` for an hour,
  and POSTs Fail events to the webhook as
  `{"source","agent_version","kind":"event","host","platform","timestamp","event":Finding,"text"}`.
- On stop (service stop, SIGTERM, `Stop`) the monitors are signalled and
  joined (10 s), then running actions are cancelled and awaited (30 s).

### Acceptances

`accept`, `unaccept` and `list_acceptances` keep accepted findings (◆) in the
`acceptances` table, one per (check, subject). Every report is scored with
`score::compute_accepting`, and accepting or withdrawing re-scores the
published report at once. The agent sets `by` and `at` from the verified
client; the request's values are ignored.

### Automatic policies (`policy.rs`)

`trait AutoPolicy { name, every, candidates, decide(&ActionPlan, now) -> Option<ActionPlan> }`.
When `registry::policies()` returns any, a thread asks each one on its own
interval (default 15 minutes): it plans every fix the current report points
at and applies whatever `decide` returns, with approver `policy:<name>` and
the same audit trail. A policy may drop items but not switch the action. It
is off by default: no policy ships yet, and the patch session's update policy
plugs in at the merge point.

### Access control (`acl.rs`)

Anyone who can open the pipe or socket may read status, plans, events, the
audit log and acceptances, and may ask for a scan. `apply_action`,
`cancel_action`, `accept`, `unaccept` and `install_licence` need a local
administrator. Everyone
else gets `Approving changes needs an administrator`.

- Windows: `GetNamedPipeClientProcessId`, then the client's process token
  must hold an *enabled* BUILTIN\Administrators group. A non-elevated UAC
  token does not count, because the group is deny-only there.
- Linux: `SO_PEERCRED` uid 0, or a member of group `khandaq-admin`. Members
  also need `khandaq` to open the socket. `service install` creates both
  groups.
- When the agent itself is **not** elevated (`run --console` as a normal
  user), a client running as the same account is also allowed. Actions then
  run with that account's own rights, so the client gains nothing. An
  elevated agent never extends this to a same-account, non-elevated client.

The audit log records the verified account (`DOMAIN\user`, or the Linux user
name) as approver, never the client's `approved_by`.

### IPC

The transport is behind a small `Listener` trait (`ipc/mod.rs`). Accepting
clients, identifying them and answering requests is shared. `ipc/pipe.rs` is
the Windows named pipe, `ipc/unix.rs` the Linux socket. At most 64 clients are
served at once.

#### Protocol (API v2, `khandaq_core::ipc`)

Each connection carries one request line (at most 64 KiB) and gets one
response line, then the agent closes it.

- Request: a JSON `Request`, tagged by `cmd`. Examples:
  `{"cmd":"status"}`, `{"cmd":"scan_now","only":"os."}`, `{"cmd":"list_actions"}`,
  `{"cmd":"plan_action","action_id":"sw.package.upgrade","args":{"package":"Microsoft.Edge"}}`,
  `{"cmd":"apply_action","plan_id":"<32 hex>","approved_by":"<replaced, see access control>"}`,
  `{"cmd":"action_status","run_id":"..."}`, `{"cmd":"cancel_action","run_id":"..."}`,
  `{"cmd":"recent_events","limit":50}` and `{"cmd":"audit_log","limit":50}`
  (default 50, max 1,000),
  `{"cmd":"accept","check_id":"...","subject":"...","by":"...","at":"<RFC 3339>","note":"...","review_on":"YYYY-MM-DD"}`,
  `{"cmd":"unaccept","check_id":"...","subject":"..."}` and `{"cmd":"list_acceptances"}`.
  Unknown fields are ignored; a missing required field is an error.
- Response: `{"ok":true,"protocol":2,"data":...}` or
  `{"ok":false,"protocol":2,"error":"...","data":null}`. The `data` of each
  request is documented on `Request`. `error` is written for people; show it
  as is.
- For client authors: planning can be slow (it may list updates), so use a
  long read timeout. Poll `action_status` every few hundred milliseconds while
  `state` is `running`. A plan id works once and expires at `expires_at`;
  after either, plan again. A response without `protocol` comes from a pre-v2
  agent.
- Legacy: the bare lines `status` and `scan-now` keep their v1 answers
  (`{ok, agent_version, scanning, report, new_problems}` and `{ok, queued}`)
  for older trays. The current tray and `khandaq-agent status` use v2.

#### Windows: named pipe

`\\.\pipe\khandaq` is a byte-mode pipe.

The pipe uses a protected DACL: SYSTEM, Administrators and the owner get full
access, while interactive users (`IU`) get only
`FILE_READ_DATA|FILE_WRITE_DATA|FILE_READ_ATTRIBUTES|SYNCHRONIZE`. Users can
therefore talk to the agent but cannot create pipe instances. The first
instance uses `FILE_FLAG_FIRST_PIPE_INSTANCE`, so if someone has already taken
the name, the agent never shares it. It keeps scanning, retries the pipe with
backoff (1 s doubling to 60 s), and records a High `agent.ipc.endpoint`
finding as an event (also shown in the status's `new_problems`).
The agent takes the name back once it is free.
`PIPE_REJECT_REMOTE_CLIENTS` blocks network clients. We chose the pipe over
polling `latest.json` because the tray needs "scan now" and the `scanning`
flag, and because it tells "agent not running" (grey icon) apart from "agent
idle".

#### Linux: Unix domain socket

`/run/khandaq/khandaq.sock` (systemd creates `/run/khandaq` as root, mode
0755, through `RuntimeDirectory=`). Socket permissions:

- The socket is mode **0660**, owner root, group **`khandaq`**. Connecting to
  a Unix socket needs write permission on it, so only root and members of
  `khandaq` can query status or ask for a scan.
- `service install` creates the `khandaq` system group if it is missing. Add
  each desktop user who should get notifications:
  `sudo usermod -aG khandaq <user>`, then log out and in again.
- If the group does not exist the agent still starts, logs a warning, and only
  root can connect.
- Only root can create files in `/run/khandaq`, so another user cannot squat
  the socket. The agent removes a stale socket left by a crash. If another
  agent answers on the socket, or the path is not a socket, it does not
  replace it: as on Windows it keeps scanning, retries with backoff and
  records the `agent.ipc.endpoint` finding.
- `KHANDAQ_SOCKET=/path/to.sock` overrides the path for the agent and its
  clients (`khandaq-agent status`, `khandaq-tray`), for unprivileged
  development runs.

### Commands

```
khandaq-agent run --console [--data-dir DIR] [--config FILE] [--once]   # foreground; --once = startup scan then exit
khandaq-agent status                                    # v2 status from the running agent, as JSON
khandaq-agent scan-now
khandaq actions list | plan <id> [k=v...] | apply <plan_id> | status <run_id> | cancel <run_id>
khandaq-agent service install|uninstall|start|stop      # elevated terminal, or sudo on Linux
```

### Webhook alerts (servers)

Off by default. Configure it in `agent.toml` (`/etc/khandaq/agent.toml` or
`%ProgramFiles%\Al-Khandaq\agent.toml`; `run --console --config FILE` overrides):

```toml
[webhook]
url = "https://hooks.example.com/khandaq"
authorization = "Bearer change-me"   # optional, sent as the Authorization header
timeout_secs = 10                    # optional
```

The agent POSTs one JSON document after a batch when the verdict is worse than
the previous batch's, or when a check reports a Fail it did not report in its
previous run. Both comparisons come from `khandaq.db`, so restarts do not
repeat alerts; the very first scan alerts unless it is Safe. Warnings alone
never alert.

```json
{
  "source": "khandaq-agent", "agent_version": "1.0.0",
  "host": "web-01", "platform": "Ubuntu 24.04.3 LTS",
  "timestamp": "2026-10-31T10:00:00Z",
  "verdict": "critical", "previous_verdict": "at_risk", "verdict_worsened": true,
  "score": {"value": 42, "verdict": "critical", "failed": 3, "warnings": 2, "passed": 20, "unknown": 1, "accepted": 0},
  "new_failures": [{"check_id": "...", "severity": "high", "status": "fail", "summary": "..."}],
  "text": "Al-Khandaq on web-01: Critical (42/100). New failure: ..."
}
```

`text` lets Slack- and Mattermost-style incoming webhooks show the alert as
is. Sending happens on a background thread with one attempt; failures are
logged. Redirects are not followed, so the Authorization header never goes to
another host. TLS uses rustls with the OS certificate store. An invalid config
file is logged and ignored (the agent still runs, without alerts). The file
can hold a token, so keep it readable by root/Administrators only.

### Install (elevated)

1. Copy `khandaq-agent.exe` and `khandaq-tray.exe` to
   `C:\Program Files\Al-Khandaq\`. A LocalSystem service must run from a folder
   that only administrators can write to, and `install` warns if it does not.
2. Run `khandaq-agent service install`. This creates an auto-start LocalSystem
   service that launches `khandaq-agent.exe service run` and restarts it on
   failure (three times, 60 s apart).
3. Run `khandaq-agent service start`.
4. Each user runs `khandaq-tray --install-autostart` once (HKCU Run). The
   MSI does not need this: it sets the HKLM Run key for every user.

To uninstall, run `khandaq-tray --uninstall-autostart` as each user, then
`khandaq-agent service uninstall`.

### Install on Ubuntu (root)

1. Build on Ubuntu (`cargo build --release -p khandaq-agent -p khandaq-tray`;
   needs `build-essential` for SQLite and ring, nothing else) and copy both
   binaries to `/usr/local/bin/`. A root service must run a binary that only
   root can change; `install` warns if the binary or a parent directory is not
   root-owned or is group/world writable.
2. `sudo khandaq-agent service install`. This creates the `khandaq` group,
   writes `/etc/systemd/system/khandaq-agent.service` with `ExecStart=`
   pointing at the binary, and runs `systemctl daemon-reload` and
   `systemctl enable --now khandaq-agent.service`.
3. Optional, servers: write `/etc/khandaq/agent.toml` (mode 0600) with a
   `[webhook]` section, then `sudo systemctl restart khandaq-agent`.
4. Desktop users: `sudo usermod -aG khandaq <user>`, log in again, then run
   `khandaq-tray --install-autostart` once as that user.

Check it with `systemctl status khandaq-agent`, `journalctl -u khandaq-agent`
and `khandaq-agent status` (as root or a `khandaq` member).

The unit is also shipped as a static file,
`packaging/linux/khandaq-agent.service` (it assumes `/usr/local/bin`), for
packagers and manual installs; `service install` compiles in the same file.
It runs as root with `Type=simple`, `Restart=on-failure`, `UMask=0027`, data,
log and cache directories mode 0750, and these hardening directives, chosen
so checks can still read `/proc`, `/sys` and `/etc`: `NoNewPrivileges`,
`ProtectSystem=strict` with `ReadWritePaths=` re-opening the paths that
approved fixes and quarantine write (`/usr`, `/etc`, `/boot`, `/opt`, `/var`,
`/home`, `/root`, `/tmp` and others), `ProtectHome=no`,
`ProtectKernelTunables`, `ProtectControlGroups`, `ProtectClock`,
`ProtectHostname`, `RestrictRealtime`, `RestrictNamespaces`,
`LockPersonality`, `SystemCallArchitectures=native` and
`RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK`. The unit file
lists what was left out on purpose and why (`PrivateDevices`,
`ProtectKernelModules`, `ProtectKernelLogs`, a capability bounding set,
`MemoryDenyWriteExecute`, `PrivateTmp`, `RestrictSUIDSGID`).

To uninstall: `khandaq-tray --uninstall-autostart` as each user, then
`sudo khandaq-agent service uninstall` (disables and stops the unit, removes
the unit file, reloads systemd). Data, logs, config and the group are kept.

## Tray

- **Polling**: a worker thread polls the agent every 30 s, or every 3 s while
  a scan runs. The UI thread runs a plain Win32 message loop for `tray-icon`.
- **Icon colour**: green for Safe, amber for AtRisk, red for Critical, and grey
  when the agent is unreachable or has no report yet.
- **Menu**: score and verdict, counts, Scan now, Open last report (renders HTML
  to `%LOCALAPPDATA%\Al-Khandaq\last-report.html` and opens it), and Quit.
- **Toasts** (`notify.rs`): one toast when the verdict worsens or a Fail
  appears that has not been seen in the last 30 days. A failure that persists
  or flaps never toasts again. When the machine is clean (verdict Safe, no
  failures), the tray shows "Your computer is safe" at most once per day.
  State is saved in `%LOCALAPPDATA%\Al-Khandaq\tray-state.json`, so restarts do
  not re-toast.
- **Single instance**: only one tray runs per session (`Local\KhandaqTray`
  mutex).

### Tray on Linux

`khandaq-tray` on Linux is a notifier without an icon (`linux.rs`).
`tray-icon` needs GTK 3 and libappindicator at build and run time, and stock
GNOME hides app indicators without an extension, so the Linux build skips it
and needs no C libraries at all (`notify-rust` speaks D-Bus through pure-Rust
`zbus`).

- **Polling**: every 30 s, or every 3 s while a scan runs, over the socket.
  "Agent unreachable" is logged once per transition, with a hint (not in group
  `khandaq`, or agent not running).
- **Notifications**: freedesktop.org notifications over D-Bus, decided by the
  same `notify::decide` as the Windows toasts, with the same state file
  format. Urgency is critical for a Critical verdict. Each notification has an
  "Open report" action that renders the HTML report and opens it with
  `xdg-open`.
- **Flags**: `--install-autostart` / `--uninstall-autostart` write or remove
  `$XDG_CONFIG_HOME/autostart/khandaq-tray.desktop` (default
  `~/.config/autostart`); `--open-report` and `--scan-now` work from a
  terminal or a launcher.
- **Files**: `$XDG_STATE_HOME/khandaq` (default `~/.local/state/khandaq`)
  holds `logs/`, `tray-state.json` and `last-report.html`.
- **Single instance**: an exclusive `flock` on `notifier.lock` there.
