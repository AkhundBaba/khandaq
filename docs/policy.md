# Organisation policy (Group Policy, Intune, Linux policy files)

An IT department can manage Al-Khandaq settings centrally. Managed settings
win over everything on the machine, and the app shows them locked, with
"Managed by your organisation".

Order of precedence, strongest first:

1. **Organisation policy**: `HKLM\SOFTWARE\Policies\Akhund Baba\Al-Khandaq`
   on Windows (Group Policy, Intune, any tool that writes that key), or
   `/etc/khandaq/policy.d/*.toml` on Linux.
2. **`agent.toml`** (admin-guide section 10.1).
3. **What people chose in the app**: update settings, malware scanning settings,
   notification preferences.
4. Built-in defaults.

Only the keys a policy sets are locked. Everything else stays editable. When
a policy is lifted, a person's own earlier choice comes back: the agent never
writes managed values into its local settings files.

## How it is read

- Windows: the registry key above. A subkey is a section and a value is a key,
  all lower case: `updates\security` is `[updates] security`. `REG_DWORD` 0/1
  is a boolean where the key expects one. `REG_SZ` numbers are accepted. A key
  whose values are named `1`, `2`, ... (or whose value names equal their data)
  is a list; `REG_MULTI_SZ` is a list too.
- Linux: every `*.toml` in `/etc/khandaq/policy.d`, in name order, merged key
  by key: a later file wins (`10-company.toml`, then `50-site.toml`). Files that
  hold the webhook secret should be `root:root 0600`.
- The agent re-reads policy every 5 minutes for update, malware scanning and
  notification settings (Group Policy itself refreshes about every 90
  minutes). Check selection, intervals, proxy, retention and the SIEM outputs
  are read when the service starts: restart it (`Restart-Service Khandaq`,
  `systemctl restart khandaq-agent`) or wait for the next boot.
- A section that cannot be read (wrong type, unknown key) is skipped, the rest
  still applies. The problem is logged, sent as SIEM event 1102, and listed by
  `khandaq status --json` under `managed.problems`.
- A managed value that would be invalid (an `http://` webhook without
  `allow_http`, a retention of 0 days) is dropped and the `agent.toml` value
  stays, so a typo in a GPO cannot switch an output off.

## Keys

| Section | Key | Type | Meaning |
|---|---|---|---|
| `checks` | `disabled` | list of strings | Check id prefixes that never run (`os.smb1`, `sw.vuln`, `net.`) |
| `checks` | `intervals` | map prefix → minutes | Run interval; the longest matching prefix wins |
| `updates` | `security`, `other` | `automatic` / `ask` | Whether updates install on their own |
| `updates` | `window` | table `start`, `end` (`HH:MM`) | Maintenance window for automatic installs |
| `updates` | `defer_days` | 0-60 | Wait before non-security updates install automatically |
| `updates` | `restart_mode` | `automatic` / `ask` | Who schedules the restart |
| `updates` | `restart_deadline_days` | 0-30 | Restart anyway after this many days; 0 = no deadline |
| `updates` | `restart_never_between` | table `start`, `end` | Quiet hours: never restart |
| `av` | `quarantine_malicious`, `quarantine_suspicious`, `kill_processes` | bool | Automatic response to detections |
| `av` | `schedule_enabled`, `schedule_every_days`, `schedule_weekday` (0 Sunday-6, 7 any), `schedule_hour` | bool / numbers | Scheduled quick scan |
| `av` | `behaviour_enabled`, `behaviour_canaries`, `behaviour_stop_ransomware`, `behaviour_stop_on_rules`, `behaviour_memory_scan`, `behaviour_network_iocs`, `behaviour_block_c2` | bool | Behaviour protection (admin guide 12.2) |
| `av` | `behaviour_learning_days` | 0-30 | Days after first start during which heuristic ransomware verdicts only alert |
| `av` | `behaviour_allow_programs` | list of paths or file names | Added to the local behaviour allowlist |
| `notifications` | `level` | `critical` / `important` / `all` | Which problems show a notification, for every user |
| `network` | `proxy`, `no_proxy` | strings | Proxy for every HTTP request of the agent |
| `webhook` | `url`, `timeout_secs`, `allow_http` | | Webhook alerts (docs/siem.md) |
| `webhook` | `authorization`, `secret` | strings | Linux policy files only; see "Secrets" below |
| `syslog` | `server`, `transport` (`udp`/`tcp`/`tls`), `facility`, `fingerprint` | | RFC 5424 syslog output |
| `event_log` | `enabled` | bool | Windows Event Log output (default on) |
| `retention` | `history_days`, `event_days`, `audit_days`, `log_days`, `db_max_mb` | numbers | Data kept |
| `self_update` | `enabled` | bool | Whether the agent updates itself and its content |
| `ai` | `approved_tools`, `approved_mcp_servers` | lists of strings | AI tools (catalogue ids or names) and MCP servers (names) people may use; `sw.ai.approved` reports the rest, nothing is blocked (admin guide 12.3) |
| `ai` | `unapproved_severity` | `low` / `medium` / `high` | Severity of those findings; Medium when unset |

Example `/etc/khandaq/policy.d/10-company.toml`:

```toml
[checks]
disabled = ["os.smb1"]                 # handled by another tool
intervals = { "sw.vuln" = 720 }        # every 12 hours

[updates]
security = "automatic"
window = { start = "01:00", end = "05:00" }
restart_deadline_days = 7

[av]
quarantine_suspicious = true

[notifications]
level = "critical"

[syslog]
server = "siem.corp.example:6514"
transport = "tls"

[self_update]
enabled = false

[ai]
approved_tools = ["claude-code", "codex"]
approved_mcp_servers = ["github"]
```

### Secrets

Everything under `HKLM\SOFTWARE\Policies` can be read by every local user, so
the ADMX template does not offer the webhook `Authorization` header or the
HMAC `secret`. Put them in `agent.toml` (readable by SYSTEM and
Administrators only); the policy's `url` and the file's `secret` combine. On
Linux a `0600` policy file may hold them.

## Group Policy (ADMX)

The template is in the release kit under `admx\`, built from
`packaging/windows/admx/` (English, Dari `fa-AF` and Pashto `ps-AF`):

1. Copy `AlKhandaq.admx` to the Central Store
   (`\\<domain>\SYSVOL\<domain>\Policies\PolicyDefinitions`) or to
   `%SystemRoot%\PolicyDefinitions` on the management machine.
2. Copy each language folder (`en-US\AlKhandaq.adml`, `fa-AF\...`,
   `ps-AF\...`) next to it.
3. In the Group Policy Management Editor: **Computer Configuration >
   Policies > Administrative Templates > Al-Khandaq**. Categories: Checks,
   Updates, Antivirus, Notifications and SIEM, Agent.

Policies: Turn off checks, Check intervals, Automatic updates, Maintenance
window, Defer non-security updates, Restart after updates, Antivirus automatic
response, Antivirus scheduled scan, Notification level, Webhook alerts,
Syslog (RFC 5424), Windows Event Log, Proxy, Data retention, Al-Khandaq
self-update, Approved AI tools, Approved MCP servers, Severity of unapproved
AI tools.

Check the result on a client with `gpupdate /force`, then
`khandaq status --json` (`managed.sources`, `managed.locked`).

## Intune

Either way below writes the same registry values as Group Policy.

**Imported ADMX (Settings Catalog / Administrative templates).** Devices >
Configuration > Import ADMX: upload `AlKhandaq.admx` with
`en-US\AlKhandaq.adml`. Then create a profile from the **Imported
Administrative templates** type and pick the Al-Khandaq settings, the same as
in the Group Policy editor.

**Custom OMA-URI (ADMX ingestion).** One custom profile, platform Windows 10
and later:

1. Ingest the template once:
   - OMA-URI: `./Device/Vendor/MSFT/Policy/ConfigOperations/ADMXInstall/AlKhandaq/Policy/AlKhandaqAdmx`
   - Data type: String; value: the whole text of `AlKhandaq.admx`.
2. Each setting, as `./Device/Vendor/MSFT/Policy/Config/AlKhandaq~Policy~<category path>/<policy>`.
   The category path is the category names from `AlKhandaq` down, joined
   with `~`. Examples (data type String):

| Setting | OMA-URI | Value |
|---|---|---|
| Security updates automatic, others ask | `./Device/Vendor/MSFT/Policy/Config/AlKhandaq~Policy~AlKhandaq~Updates/AutomaticUpdates` | `<enabled/><data id="SecurityMode" value="automatic"/><data id="OtherMode" value="ask"/>` |
| Maintenance window 01:00-05:00 | `.../AlKhandaq~Policy~AlKhandaq~Updates/MaintenanceWindow` | `<enabled/><data id="WindowStart" value="01:00"/><data id="WindowEnd" value="05:00"/>` |
| Restart deadline 7 days | `.../AlKhandaq~Policy~AlKhandaq~Updates/RestartPolicy` | `<enabled/><data id="RestartMode" value="ask"/><data id="RestartDeadline" value="7"/>` |
| Turn off two checks | `.../AlKhandaq~Policy~AlKhandaq~Checks/DisabledChecks` | `<enabled/><data id="DisabledList" value="os.smb1&#xF000;net.wifi"/>` |
| Critical notifications only | `.../AlKhandaq~Policy~AlKhandaq~Reporting/NotificationLevel` | `<enabled/><data id="Level" value="critical"/>` |
| Syslog over TLS | `.../AlKhandaq~Policy~AlKhandaq~Reporting/Syslog` | `<enabled/><data id="SyslogServer" value="siem.corp.example:6514"/><data id="SyslogTransport" value="tls"/>` |
| No self-update | `.../AlKhandaq~Policy~AlKhandaq~Agent/SelfUpdate` | `<disabled/>` |

(`&#xF000;` separates list items in OMA-URI data.) Intune reports each row's
status; a row with a wrong `data id` fails there, not on the client.

**PowerShell or a remediation script** can also write the values directly,
for example:

```powershell
$k = 'HKLM:\SOFTWARE\Policies\Akhund Baba\Al-Khandaq\updates'
New-Item -Force $k | Out-Null
Set-ItemProperty $k security automatic
Set-ItemProperty $k defer_days 7 -Type DWord
```

## In the app

The app reads `managed.locked` from the agent's status. A locked control is
disabled and carries "Managed by your organisation". The Settings screen lists
where the policy came from. The agent enforces policy whatever a client sends:
a changed update setting is stored as the person's own choice but the managed
value stays in force.
