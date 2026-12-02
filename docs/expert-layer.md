# Expert layer

Six features on top of the existing check → finding → score → action
architecture. Nothing here adds a privileged execution path: everything that
changes the machine is an `Action`, planned read-only, approved by a verified
administrator over IPC, audited, and rescanned afterwards.

## Where things live

| Piece | Crate / file | Kind |
|---|---|---|
| Fix-first ranking | `khandaq-core/src/expert/priority.rs` | pure function, unit-tested |
| Machine role + role advice | `khandaq-core/src/expert/role.rs` | pure `classify` + `advice`; small `detect()` |
| Essential Eight coverage | `khandaq-core/src/expert/coverage.rs` | pure, reads `frameworks.rs` |
| Hardening profile catalogue | `khandaq-core/src/expert/profiles.rs` | data |
| Drift comparison | `khandaq-core/src/expert/drift.rs` | pure |
| Incident triage | `khandaq-core/src/expert/triage.rs` | pure, groups existing findings |
| One read-only IPC answer | `Request::Insights` → `expert::Insights` | built by `expert::insights()` |
| Profile apply / rollback actions | `khandaq-agent/src/profiles.rs` | two `Action`s + journal table |
| Drift baseline + events | `khandaq-agent/src/drift.rs` | `baseline` table, `agent.drift` events |
| UI | `ui/js/screens/expert.js`, `triage.js`, finding detail, overview card | i18n en/ps/fa-AF |

`Insights` is computed by the agent from its latest merged report, the
acceptances, the detected role, recent events and the profile journal. The
desktop app's `--demo` backend calls the same `expert::insights()` on its
fixture, so both paths share one implementation. Old agents answer
`insights` with "invalid request"; the app then simply hides the expert views.

## 1. Fix first

`priority::rank(findings, acceptances, role, has_action)` groups problems
(Fail/Warn, not accepted) by check, keeps each check's worst finding and
scores it:

- severity base (Critical 100, High 60, Medium 30, Low 12, Info 4), Warn ×0.6;
- known exploited (`sw.vuln.kev`, KEV evidence, ransomware use) +40;
- reachable from the network (remote-access checks, ports bound to
  non-loopback addresses) +20;
- ATT&CK techniques the control blunts, +5 each up to +15; Essential Eight
  ML1 control +10;
- a one-click action exists (and the agent has it) +10;
- high effort (firmware, hardware, OS reinstall) −15;
- role adjustment from `role::advice` (see 3).

Every adjustment is returned as a reason code, so the UI can say *why* an item
is first, within its severity: severity always comes first, so a Critical is
never below a High. Ties break on check id: deterministic. The ranking
never drops a problem; it only orders them.

## 2. Framework references and Essential Eight coverage

`Insights.frameworks` carries the `frameworks.rs` mapping for each check in the
report; the finding detail shows E8 strategy + level, the baseline setting and
ATT&CK ids linked to `https://attack.mitre.org/techniques/T1234/001/`.

`coverage::essential_eight()` gives, per strategy, the checks that map to it
on this platform and their worst status per maturity level. It states three
kinds of gap explicitly: strategies no check covers, maturity levels no check
covers, and checks that could not run. It never computes an overall maturity
level: the UI says that these checks are a subset of the requirements and
passing them does not establish any level.

## 3. Machine role

`role::detect()` combines the existing `Edition` (workstation / server /
domain controller, from `ProductType` or the Linux desktop-session test) with
a battery / portable-chassis signal (`GetSystemPowerStatus`; Linux
`/sys/class/power_supply` and DMI chassis type). `classify()` is pure and
tested. Roles: laptop, desktop, server, domain controller, with the signals
that led there.

`role::advice(check_id, role)` returns a priority delta and a note key, e.g.
RDP: +15 on a laptop ("rarely needed, turn it off") vs −10 on a server
("expected; keep it behind NLA/VPN, never internet-facing"); Wi-Fi checks −20
on wired roles, +10 on laptops; disk encryption +20 on laptops; domain
controller checks +20 on a DC. Advice never hides a finding or changes the
score or verdict.

## 4. Hardening profiles

Catalogue of well-understood, reversible settings: Windows registry DWORDs
under HKLM (policy keys and documented LSA/SMB/WDigest values) and Linux sysctl
integers. Basic ⊂ Recommended ⊂ Strict. Strict settings carry a compatibility
warning (old NAS/SMB devices, NTLM-only apps, P-node name resolution, USB
storage, containers and debuggers). Settings whose undo is not a registry
write (LSA protection with UEFI lock, PowerShell v2 removal, BitLocker) are
deliberately left out.

Two actions in the agent:

- `expert.profile.apply {profile}` — `plan` reads every setting's current value
  and lists only those that differ (one combined plan, `from` → `to`); the
  setting ids and a fresh profile-run id are written into the plan's args by
  the agent, so the client cannot choose them. `apply` first journals the
  prior values (re-read at apply time) in the agent's database, then writes.
- `expert.profile.rollback {run}` — `plan` reads the journal (agent-owned, never
  client-supplied values) and lists each setting going back to its prior value
  (or being deleted when it was absent); `apply` writes those and marks the run
  rolled back. A run rolls back once.

Writers sit behind a `SettingStore` trait: a Windows registry store (fixed HKLM
paths from the catalogue, 64-bit view), a Linux store (writes `/proc/sys/...`
directly — no `sysctl` exec — and one `/etc/sysctl.d/60-khandaq-<id>.conf` per
setting, opened `O_NOFOLLOW`), and an in-memory store for tests. Both actions
`requires_admin`; plan/approve/apply, single-use plan ids, the audit row and
the rescan are the existing path.

## 5. Drift

After each tick the agent compares each check that ran with its baseline: the
last state in which every finding of that check passed. A check whose
baseline passed and which now fails or warns raises a **regressed** event; a
configuration check (admins, hardening, firewall, DNS, proxy, hosts, SSH,
Defender exclusions, root certificates) that still passes but whose evidence
changed raises a **changed** event. A check with no baseline (first run, or
never passed) raises nothing, so drift is distinct from first-run findings.
Events are `agent.drift` findings in the existing events table and status
`new_problems`, so the tray notifies as it does for monitor events.

## 6. "I think I've been hacked"

`triage::build()` groups the latest findings and the last 7 days of events
into sections (persistence, administrator accounts, remote access, malware scan
detections, listening ports and network redirection, USB devices), problems
first. The page is read-only apart from "Scan everything now"; the next steps
(disconnect, preserve evidence, change passwords from a clean device, contact
IT) are static text in all three UI languages.

## Security choices for review

- No new IPC command changes anything: `insights` is read-only; profiles are
  ordinary actions behind `apply_action`'s admin check.
- Profile plans and rollbacks only touch catalogue entries; the values written
  come from the catalogue or from the agent's own journal, never from IPC args.
- Linux writes use fixed paths, `O_NOFOLLOW`, no process execution.
- Drift and triage add no collection; they reuse what checks and monitors
  already gather.

## In the app

- **Expert** (rail, Alt+3): tabs *Fix first*, *Essential Eight*, *Hardening*,
  *Changes*. The overview's "What needs you" card becomes "Fix first" (top 3)
  when the agent answers `insights`, and gains an "I think I've been hacked"
  card. The finding detail gains "Standards and attack techniques": rank, role
  note, E8 strategy + level, baseline settings, ATT&CK ids. ATT&CK links go
  through `open_url("attack:T1234.001")`, which only ever opens
  `https://attack.mitre.org/techniques/...` for a well-formed id.
- **Triage** page (`#triage`, from the overview card).
- Browser preview (`ui/` over a static server) serves
  `fixtures/insights.json`, generated from the `--demo` backend; a test fails
  when it is stale (`KQ_UPDATE_FIXTURES=1 cargo test -p khandaq-app`).
  Screenshots: `crates/khandaq-app/docs/screenshots/expert-*.jpg`.

## Not done / known limits

- No administrator override of the detected role; Windows reads the battery
  only (no SMBIOS chassis type), so a desktop on a UPS that reports a system
  battery is taken for a laptop.
- Drift "changed" fingerprints the evidence of configuration checks; a check
  that puts a volatile value in passing evidence would be noisy and should be
  taken off `CONFIG_CHECKS`. Drift is not sent to the webhook.
- The real registry and sysctl stores are not exercised by tests (that would
  change the test machine); rollback is tested with an in-memory store, both
  directly and end to end over IPC.
- Profiles do not cover ASR rules, Office macro policy, LSA protection or
  PowerShell 2.0 removal (see the catalogue's module docs for why).
- Triage has no evidence-export bundle; "new administrators" relies on drift
  of `os.accounts.admins`.
- `khandaq` CLI has no `insights` subcommand; profiles work through the
  generic `khandaq actions plan/apply`.
- Pashto and Dari strings are machine-written (see `ui/i18n/REVIEW.md`).
