# SIEM outputs: Event Log, syslog, webhook

The agent reports security events three ways. Each is optional and they can
be combined.

| Output | Turn on with | Carries |
|---|---|---|
| Windows Event Log | on by default (`[event_log] enabled = false` to stop) | every event below |
| Syslog (RFC 5424) | `[syslog] server = "host:port"` | every event below |
| Webhook | `[webhook] url = "https://..."` | scan alerts and monitor alerts (admin-guide section 13) |

Settings go in `agent.toml` or in organisation policy (docs/policy.md).
`khandaq-agent siem-test` sends one test event (1000, `test: true`) to each
configured output and prints the result, so a firewall or certificate
problem shows at once.

## Event catalogue

Ids and names are a contract: they never change meaning and are never reused.
New events get new ids. Levels: Information, Warning, Error.

| Id | Name | Level | When | Data keys |
|---|---|---|---|---|
| 1000 | `agent.started` | Info | The agent started | `config`, `elevated` |
| 1001 | `agent.stopped` | Info | The agent stopped normally | |
| 1100 | `config.invalid` | Error | `agent.toml` cannot be read or is invalid; the agent runs on defaults | `path`, `problem` |
| 1101 | `config.policy` | Info | Organisation policy applied at start | `sources`, `managed` (comma-separated keys) |
| 1102 | `config.policy_problem` | Warning | Part of the policy was ignored | |
| 1103 | `config.settings_changed` | Info | Update settings changed through the app or CLI | `by`, `settings` |
| 2000 | `verdict.worse` | Warning (Error when Critical) | The verdict got worse than the previous scan's | `previous_verdict`, `verdict`, `score`, `failed`, `warnings` |
| 2001 | `verdict.better` | Info | The verdict improved | same |
| 2100 | `finding.new_fail` | Warning (Error for High/Critical) | A check reports a Fail it did not report in its previous run | `check_id`, `severity`, `domain` |
| 3000 | `av.detection` | Error | The malware scanning monitor reports a detection (file watch, removable drive, scheduled scan) | `check_id`, `severity`, `path`, `sha256`, `rule`, `verdict` (those present) |
| 3001 | `monitor.alert` | Warning | Another monitor reports a Fail event | `check_id`, `severity`, `subject`, `process` (those present) |
| 3002 | `av.behaviour` | Error (Warning for Medium) | Behaviour protection: a rule matched, ransomware activity, a canary, backup deletion, a C2 connection or code in memory | `check_id`, `severity`, `detection_id`, `kind`, `title`, `rule`, `rule_author`, `rule_license`, `process`, `pid`, `path`, `tree`, `response`, `attack`, `simulated` (those present) |
| 4000 | `fix.applied` | Info | An approved fix (or automatic policy) completed | `action_id`, `run_id`, `approved_by`, `status`, `items`, `items_failed`, `reboot_required` |
| 4001 | `fix.failed` | Warning | A fix failed, partly failed or was cancelled | same |
| 4002 | `fix.undone` | Info | A rollback completed | same |
| 5000 | `tamper.clock` | Warning | The clock is earlier than a time the agent has already seen | |
| 5001 | `tamper.access_refused` | Warning | A non-administrator asked the agent for an administrator-only change | `client`, `request` |

Values are strings. Verdicts: `safe`, `incomplete`, `at_risk`, `critical`.
Severities: `info`, `low`, `medium`, `high`, `critical`. Message text is
English.

## Windows Event Log

- Log **Al-Khandaq** under *Applications and Services Logs*, source
  **Al-Khandaq**. The MSI and Inno setup register both; the service repeats
  the registration at every start.
- The message file is `%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\EventLogMessages.dll`,
  part of every supported Windows. It maps every id to the event's own text,
  so Event Viewer shows the message plus `key: value` lines and a last line
  `event: <name> (<id>)`.
- Where the source is not registered (a portable copy run without
  installing), events go to the **Application** log with Windows' "The
  description for Event ID ... cannot be found" preamble; the text follows it.
- Collect with Windows Event Forwarding (`<Select Path="Al-Khandaq">*</Select>`),
  or any agent that reads classic logs (Splunk `WinEventLog://Al-Khandaq`,
  Elastic `winlog` with `name: Al-Khandaq`, Wazuh `<location>Al-Khandaq</location>`).

```powershell
Get-WinEvent -LogName Al-Khandaq -MaxEvents 20 | Format-Table TimeCreated, Id, LevelDisplayName, Message -Wrap
```

## Syslog

```toml
[syslog]
server = "siem.corp.example:6514"
transport = "tls"      # udp (default, port 514), tcp (514) or tls (6514)
facility = 13          # default 13, log audit
fingerprint = "..."    # optional, TLS: SHA-256 (hex) of a self-signed collector certificate
```

- RFC 5424 messages. UDP: one datagram per event, cut at 2048 bytes
  (RFC 5426). TCP and TLS: octet counting (`<length> <message>`, RFC 6587 /
  RFC 5425). TLS 1.2 or 1.3; the server certificate must chain to the
  operating system's roots and match the host name, or match the pinned
  fingerprint.
- The connection is kept open and re-opened once per event after a failure.
  Events during an outage are dropped (the agent's own log and the Event Log
  keep them); the outage is logged once.
- Format:

```
<107>1 2026-11-04T10:00:00.000Z WEB-01 khandaq-agent 4312 finding.new_fail [khandaq@32473 id="2100" check_id="os.uac" domain="os" severity="critical"] BOM New failure: User Account Control is off
```

  PRI = facility × 8 + severity (6 Info, 4 Warning, 3 Error). APP-NAME is
  `khandaq-agent`, PROCID the agent's PID, MSGID the event name. The one
  structured-data element `khandaq@32473` carries `id` and every data key
  (`"`, `\` and `]` escaped). 32473 is the documentation enterprise number of
  RFC 5612; the SD-ID will stay `khandaq@32473`.

## Webhook

Payloads are described in admin-guide section 13. Delivery:

- `https://` only. A plain `http://` URL is refused (the config is reported
  invalid) unless `allow_http = true`.
- **Signature.** With `secret` (16 characters or more) set, each POST carries:

  | Header | Value |
  |---|---|
  | `X-Khandaq-Timestamp` | Unix time in seconds when this attempt was sent |
  | `X-Khandaq-Signature` | `sha256=` + lowercase hex HMAC-SHA256 over `<timestamp>.<raw body>` with the secret |
  | `X-Khandaq-Delivery` | Unique id of the alert; the same on every retry |

  A receiver recomputes the HMAC over the exact bytes it received, compares in
  constant time, refuses timestamps more than 5 minutes from its clock, and
  drops a `X-Khandaq-Delivery` it has already processed. Python:

  ```python
  import hashlib, hmac, time
  def verify(secret: bytes, headers, body: bytes) -> bool:
      ts = headers["X-Khandaq-Timestamp"]
      if abs(time.time() - int(ts)) > 300:
          return False
      want = "sha256=" + hmac.new(secret, ts.encode() + b"." + body, hashlib.sha256).hexdigest()
      return hmac.compare_digest(want, headers["X-Khandaq-Signature"])
  ```

- **Queue.** Each alert is first written to `state\webhook-queue` (Linux
  `/var/lib/khandaq/state/webhook-queue`), then sent by one thread, oldest
  first. Network errors, timeouts, 5xx, 408 and 429 are retried after 30 s,
  doubling to at most 1 hour; the queue survives restarts. Any other 4xx is
  permanent: the alert is dropped and logged. At most 1000 alerts and 7 days
  are kept.
- Redirects are not followed, so the `Authorization` header and the signature
  never reach another host.
