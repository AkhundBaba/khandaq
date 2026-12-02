# Al-Khandaq agent local API, version 2

The agent (`khandaq-agent`, SYSTEM on Windows, root on Linux) serves a local
API that the desktop app, the tray, the CLI (`khandaq`) and your own scripts
use. The types live in `crates/khandaq-core/src/ipc.rs`; this page is the
contract.

## Transport

| Platform | Endpoint |
|---|---|
| Windows | named pipe `\\.\pipe\khandaq` |
| Linux | Unix socket `/run/khandaq/khandaq.sock` (group `khandaq` may connect) |

`KHANDAQ_SOCKET` points a client (and a console agent, `khandaq-agent run
--console`) at another endpoint, for development and tests.

One connection carries **one request line and one response line**, both UTF-8
JSON ending in `\n`. Requests are at most 64 KiB. The agent reads within a few
seconds of the connection and closes it after answering.

**Verify the server before you trust its answer.** Clients check that the
endpoint is served by the `Khandaq` service (Windows: the pipe's server
process runs as LocalSystem in that service) or by root (Linux: `SO_PEERCRED`),
and refuse anything else (`khandaq_core::agent_link`). With `KHANDAQ_SOCKET`
a server running as the client's own account is accepted too.

## Versioning

Every response carries `"protocol": 2`. Within version 2:

- new requests and new optional response fields may appear (ignore what you
  do not know);
- no field is removed, renamed or changes type; no request changes meaning.

Anything else is version 3, with a release note. A response without
`protocol` comes from an agent older than 1.0: treat it as unsupported.
`khandaq.report/1` (the report document), `khandaq.diff/1` and
`khandaq.diagnostics/1` are versioned the same way, by their `schema` field.

## Request and response

```json
{"cmd": "plan_action", "action_id": "sw.package.upgrade", "args": {"package": "Microsoft.Edge"}}
```

```json
{"ok": true, "protocol": 2, "data": { ... }}
{"ok": false, "protocol": 2, "error": "Approving changes needs an administrator", "data": null}
```

`error` is English for people, except two fixed strings clients may match on:

| `error` | Meaning |
|---|---|
| `Approving changes needs an administrator` | The request needs an administrator client (below) |
| `This is an organisation feature and needs an Al-Khandaq organisation key` | An organisation feature (today: a signed `compliance_report`) was asked for without a key that grants it. Fixes, profiles and automatic policies never return it: they need no licence |

The bare lines `status` and `scan-now` (no JSON) are still answered for trays
older than 1.0; do not use them.

## Who may call what

Any client that can connect may read. **Changes need an administrator**: on
Windows a client whose token has the Administrators group enabled (an
elevated process), on Linux root or a member of `khandaq-admin`. A console
agent not running elevated also accepts its own account. Who approved is
always the account the agent verified, never a name in the request.

Administrator-only requests are marked ★.

## Requests

| `cmd` | Fields | `data` |
|---|---|---|
| `status` | | `StatusData`: `agent_version`, `scanning`, `scan_progress?`, `report` (the merged report or `null` before the first scan), `new_problems` (findings), `monitors` (ids), `running_actions` (`RunStatus`), `licence` (`LicenceStatus`), `install_id?`, `hostname?`, `db_schema?`, `managed?` (`ManagedSummary`: `sources`, `locked` dotted keys, `problems?`; see policy.md), `evidence_key_id?` |
| `scan_now` | `only?` (check id prefix) | `{"queued": true}`. Manual scans closer than 30 s together are merged. |
| `list_actions` | | `[ActionInfo]`: `id`, `title`, `domain`, `description`, `requires_admin`, `reversible` |
| `plan_action` | `action_id`, `args?` (string map) | `PlannedAction`: `plan_id`, `plan` (`ActionPlan`: `summary`, `items`, `reboot_may_be_required`, `warnings`), `expires_at`. Read-only. |
| `get_plan` | `plan_id` | `PlannedAction` again, without using it up |
| `apply_action` ★ | `plan_id`, `approved_by` (ignored: the verified account is recorded) | `RunStatus`: `run_id`, `action_id`, `state` (`queued`, `running`, `finished`), `progress?`, `outcome?`, `items?`, `stopping` |
| `action_status` | `run_id` | `RunStatus` |
| `cancel_action` ★ | `run_id` | `RunStatus`; the run stops after its current item |
| `recent_events` | `limit?` (default 50, at most 1000) | `[Finding]`, newest first |
| `audit_log` | `limit?` | `[ActionOutcome]`, newest first: `action_id`, `status`, `started_at`, `finished_at`, `items`, `reboot_required`, `approved_by` |
| `accept` ★ | `check_id`, `subject?`, `note?`, `review_on?` (`by` and `at` are set by the agent) | `Acceptance` as stored |
| `unaccept` ★ | `check_id`, `subject?` | `{"removed": bool}` |
| `list_acceptances` | | `[Acceptance]` |
| `insights` | | Fix-first `priorities`, `frameworks`, `essential_eight`, `role`, `profiles`, `profile_runs`, `drift`, `triage` |
| `install_licence` ★ | `key` (a `KQL1.` key or `.lic` text) | `LicenceStatus` |
| `start_plan` | `action_id`, `args?` | `PlanJob`: `job_id`, `state` (`planning`, `ready`, `failed`), `planned?`, `error?` |
| `plan_status` | `job_id` | `PlanJob` |
| `pending_updates` | | `PendingList`: `items`, `sources`, `reboot_pending`, `restart_at?` |
| `update_settings` | | `UpdateSettings` |
| `set_update_settings` ★ | `settings` | `UpdateSettings` as saved |
| `privacy` | | `PrivacySettings` |
| `set_privacy` ★ | `settings` | `PrivacySettings` as saved (values `agent.toml` sets stay) |
| `schedule_restart` ★ | `in_minutes` (5–10080) | `{"restart_at": "..."}` |
| `cancel_restart` ★ | | `{"cancelled": bool}` |
| `report_user_updates` | `items`, `error?` (from a signed-in person's helper) | `{"stored": n}` |
| `record_user_run` | `outcome` | `{"recorded": true}` |
| `collect_diagnostics` ★ | | `DiagnosticsBundle`: `file_name`, `zip_base64` (standard base64 of the zip, see the administrator guide, section 18.7) |
| `compliance_report` | `format` (`pdf`, `html`, `csv`, `json`), `sign?` | `ComplianceReport`: `file_name`, `format`, `content_base64`, `signature?` (`EvidenceSignature`, save as `<file>.sig.json`). The agent renders and signs its own evidence (`khandaq.evidence/1`); it never signs bytes a client sends. |
| `score_history` | `days?` (default 90, 1–400) | `ScoreHistory`: `days`, `points` (oldest first): `run_id`, `at`, `kind`, `score`, `verdict`, `failed`, `warnings`, `passed`, `unknown`, `domains` (score per domain at that scan). At most 600 points; older scans are thinned. |
| `scan_diff` | `from`, `to` (run ids from `score_history`) | `ScanDiff`: `from`, `to` (`ScorePoint`), `appeared`, `resolved`, `changed` (`DiffItem`: `check_id`, `domain`, `severity`, `before?`, `after?`, `summary`). A problem is matched by check and `subject` evidence, else its summary. |

`EvidenceSignature`: `schema` (`khandaq.evidence-signature/1`), `file`,
`format`, `sha256`, `size`, `signed_at`, `host`, `install_id?`,
`agent_version`, `algorithm` (`Ed25519`), `key_id` (16 hex), `public_key`
and `signature` (standard base64). The signed bytes are
`EvidenceSignature::message()`: the schema line, then `file=`, `format=`,
`sha256=`, `size=`, `signed_at=` (RFC 3339, seconds, `Z`), `host=`,
`install_id=`, `agent_version=`, `key_id=`, one per line, each ending in `
`.
`khandaq verify-report FILE` checks it.

A `Finding` has `check_id`, `domain` (`hardware`, `os`, `software`,
`network`), `severity` (`info`, `low`, `medium`, `high`, `critical`), `status`
(`pass`, `warn`, `fail`, `error`, `not_applicable`), `summary`, `evidence`
(string map; `subject` names the item an acceptance can target),
`remediation?`, `fix?`, `references`, `observed_at`. The full report shape is
the JSON Schema `docs/schemas/khandaq.report-1.schema.json`.

## Examples

PowerShell:

```powershell
$pipe = New-Object System.IO.Pipes.NamedPipeClientStream('.', 'khandaq', 'InOut')
$pipe.Connect(5000)
$w = New-Object System.IO.StreamWriter($pipe); $r = New-Object System.IO.StreamReader($pipe)
$w.WriteLine('{"cmd":"status"}'); $w.Flush()
($r.ReadLine() | ConvertFrom-Json).data.report.score
```

This does not verify the server; prefer `khandaq status --json` or
`khandaq report --json`, which do.

Linux:

```
printf '{"cmd":"recent_events","limit":5}\n' | socat - UNIX-CONNECT:/run/khandaq/khandaq.sock
```

## The CLI is a thin client

Every `khandaq` agent command (`status`, `report`, `scan-now`, `events`,
`audit`, `accept`, `unaccept`, `acceptances`, `insights`, `updates`, `diag`,
`actions ...`, `licence`) sends one of the requests above and, with `--json`,
prints its `data` unchanged (`report` prints the `khandaq.report/1`
document built from `status.report`).
