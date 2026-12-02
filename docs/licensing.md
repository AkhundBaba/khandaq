# Organisation keys and software licensing

Source and binary license scope is described in [LICENSING.md](../LICENSING.md).
Organisation keys identify entitlements in official builds. They do not limit
rights to modify or redistribute covered code under the applicable license.

**The Al-Khandaq endpoint is GPL-3.0-only for personal and commercial use.**
With no organisation key at all it
scans, monitors, reports and fixes: every action, hardening profile, automatic
policy and rollback on a single computer works. It is paid for by donations
(<https://akhundbaba.af/al-khandaq/donate>).

A licence key ("organisation key") unlocks **organisation features only**:

| Feature flag | What it unlocks | In this version |
|---|---|---|
| `org.fleet` | Enrolling in a fleet server and being managed from it | Flag defined; the agent's fleet client is not wired yet (Wave 8A) |
| `org.reports` | Signed compliance reports an auditor can verify offline | **Enforced**: `khandaq report --sign` and "Sign it" in the app |
| `org.policy` | Central hardening policy pushed to many machines | Flag defined; feature not built yet (Wave 8C) |
| `org.mirror` | Tooling that builds an offline update mirror | Flag defined; feature not built yet (Wave 8C) |

Decided by the project leadership on 2026-11-12.
Before that date a licence was needed to run fixes; that rule is gone.

Keys are checked entirely on the machine: nothing phones home, air-gapped
networks work, and no server outage can switch anything off.

## What never needs a licence

- Scans, monitors, notifications, history and unsigned reports.
- Every fix: actions, "Fix all safe", hardening profiles, automatic policies.
- Every undo and profile rollback.
- Malware scanning: scans, quarantine, restore, delete, rules and content updates.
- Managed settings an organisation already deploys through Group Policy,
  Intune or `policy.d` (docs/policy.md). They are security settings, and are
  not behind a key.

**Fixes still need an administrator.** That is unchanged and has nothing to do
with licences: only a local administrator (or root / `khandaq-admin`) can
approve a change (admin guide, section 1). A key never replaces that approval
and its absence never adds a second gate.

## What a key controls

| Key state | Everything on this computer (scans, fixes, undo) | Organisation features |
|---|---|---|
| `missing` (no key: the normal state at home) | yes | no |
| `valid` | yes | the features the key carries |
| `grace`: up to 7 days after expiry | yes | yes, with a notice in the app |
| `expired`, `invalid`, `other_machine`, `not_yet_valid` | yes | no |
| `clock_back` (trial keys only, see below) | yes | no, until the clock is right |

An organisation feature asked for without a key that grants it is refused
with `This is an organisation feature and needs an Al-Khandaq organisation
key`. The decision is made in the agent
(`crates/khandaq-agent/src/licence.rs`): code that enters an organisation
feature calls `Licensing::require_feature("org....")` (or `has_feature`).
The app and CLI only show what the agent reports: `status.licence`, with
`org_features` listing what is usable now. `status.licence.fixes_allowed` is
kept for older clients and is always `true`.

## What it does and does not protect

- **Does:** nobody can make or change a key without Akhund Baba's private key
  (Ed25519 signatures). Every key names its licensee, shown in the app. Short
  expiry dates make a leaked key run out by itself.
- **Does not:** stop someone who patches the check out of the binary. No
  client-side scheme can. Code signing is what lets users tell a patched copy
  from the real one.

## The licence key

```text
KQL1.<base64url(JSON payload)>.<base64url(Ed25519 signature)>
```

The payload: `id` (random, quote it for renewals), `licensee`, `issued`,
`expires`, `features` (a list of the flags above), and optionally `machine` (a
machine code) and `valid_days`. Unknown feature names are ignored.

The format did not change with the free model: it is still `KQL1`, the same
fields, the same signature.

### Keys issued before feature flags

Keys issued before 2026-11-12 carry `features: ["fix"]`. They keep working:

| Old key | Under the free model |
|---|---|
| `features: ["fix"]` (every key issued so far, including the 100 start-at-install keys of 2026-11-02) | Verifies as before and grants **all four** organisation features for its period. |
| `features: []` (the old "read-only" licence) | Verifies; grants no organisation feature. Fixes work anyway, as they do with no key. |

Why all four: `fix` used to unlock the whole product, and nobody who was given
a key should lose something by upgrading. Those keys are short (30 days from
install), so this is at most a 30-day organisation trial per key, and three of
the four features are not built yet. The app and `khandaq licence` show the
key's own names (`fix`) under `features` and what they grant under
`org_features`. The mapping is `Licence::granted` in
`crates/khandaq-licence/src/lib.rs`.

New keys carry `org.*` names. The issuing tool still accepts `fix` next to
them, for a key that must also work on an agent older than 1.0 (those agents
turn fixes off without it).

### Two kinds of key

- **Fixed dates** (no `valid_days`): valid from `issued` to `expires`. This is
  what a paying organisation gets.
- **Trial** (`valid_days`, "start at install"): runs `valid_days` from the
  first time it is installed on a computer, never past `expires`;
  `expires - valid_days` is the last day it can be installed. Use these for
  time-limited organisation trials handed out over time.

The signature covers `al-khandaq licence v1\n` + the payload bytes. A `.lic` file
holds the same key plus `#` comment lines; whitespace and line breaks are
ignored. Format and checks: `crates/khandaq-licence`.

## Keys

| File | What | Trusted by |
|---|---|---|
| `crates/khandaq-licence/keys/release.pub` | Akhund Baba's release public key(s), one base64 key per line | every build |
| `crates/khandaq-licence/keys/dev.pub` | legacy development public key; its private half is not needed by public builds or tests | ordinary debug builds only, never an ordinary release package |
| Process-local generated test key | generated once per test process; no private fixture file | unit tests and the `dev-key` test feature only |

The licence key is **separate from the update-signing key**
(`packaging/UPDATES.md`): a leaked licence key must never sign an update.

### One-time setup: the release key

Do this on an offline machine (no network), with the repository copied over:

```
cargo run --release -p khandaq-licence --features issue -- keygen --out E:\licence-signing.key
```

1. Paste the printed public key into `keys/release.pub` and commit it.
2. Keep `licence-signing.key` offline, with a second copy in a safe. Anyone
   who has it can issue keys; whoever loses it can issue no more.
3. The packaging scripts refuse to build while `release.pub` has no key.

**Rotating:** make a new key, add its public key as a second line, issue new
licences with it, and remove the old line once every licence it signed has
expired. **If the private key leaks:** remove its line and ship a new release
at once; keys it signed stop working in that release. Home users notice
nothing: they have no key.

## Issuing a key

The issuing tool runs on the offline machine and is never packaged.

```
khandaq-licence issue --key E:\licence-signing.key --to "Ministry of Example" --until 2027-12-31 --out example.lic
khandaq-licence issue --key E:\licence-signing.key --to "Example Ltd" --days 365 --features org.reports --out reports-only.lic
khandaq-licence issue --key E:\licence-signing.key --to "Kabul office PC-17" --until 2027-03-31 --machine 1A2B3-C4D5E-6F708-192A3 --out pc17.lic
khandaq-licence issue --key E:\licence-signing.key --to "Herat clinic (trial)" --days 30 --activate-within 365 --out herat.lic   (trial: 30 days from install, install within a year)
khandaq-licence batch --key E:\licence-signing.key --count 100 --prefix "Al-Khandaq trial" --days 30 --activate-within 365 --out-dir E:\licences
khandaq-licence inspect example.lic
```

`--features` takes a comma-separated list of `org.fleet`, `org.reports`,
`org.policy`, `org.mirror`; the default is all four. A misspelt name is
refused, so a key that grants nothing cannot be signed by accident.

`batch` writes `licence-001.lic` ... and an `index.csv` (id, install-by date,
latest end, and an empty `assigned_to` column to record who got which key).

(`cargo run --release -p khandaq-licence --features issue -- <command>`, or the
built `target\release\khandaq-licence.exe`.) Longest licence: 3650 days.

- **Machine-bound** keys work on one computer only. The customer reads the
  machine code in the app (Settings > Licence) or with `khandaq licence`. The
  code is a hash of the OS machine id (`MachineGuid` on Windows,
  `/etc/machine-id` on Linux). It changes when Windows is reinstalled or the
  Linux machine id is reset. Copies of a disk image that was cloned without
  resetting its machine id share one machine code, so one machine-bound
  key works on all of them.
- Keys without `--machine` work on any computer: one key for a whole rollout.

## Installing a key

Only organisations need this. Each way ends with the same check in the agent;
it refuses a key that is damaged, unsigned, expired or for another machine.
Installing a key needs an administrator.

| Where | How |
|---|---|
| App | Settings > Licence > Enter organisation key: paste the key or the whole `.lic` file, press Install key. A standard user gets a UAC (Windows) or polkit (Linux) prompt. |
| CLI (administrator / root) | `khandaq licence install example.lic` or `khandaq licence install KQL1....`; `khandaq licence` shows the state. |
| MSI | `msiexec /i AlKhandaq-1.0.0-x64.msi /qn LICENCE_KEY=KQL1....` writes `[licence] key` to `agent.toml`. Hidden: not written to the MSI log. An upgrade with a new `LICENCE_KEY` replaces the old one. |
| Inno setup.exe | `/LICENCE_KEY=KQL1....`, only when `agent.toml` has no `[licence]` section yet. |
| By hand | Add `[licence]` / `key = "KQL1...."` to `agent.toml` and restart the agent. |

Installed keys are kept in the data folder (`state/licence.key`,
SYSTEM/Administrators or root only). When both that file and `agent.toml` hold
a key, the agent uses the one that is valid now and runs longest.

`khandaq licence` exits 0 with no key (free use is not an error) and with a
usable key; it exits 1 only when an installed key cannot be used.

## Expiry and grace

Organisation features keep working for **7 days** after the key ends (the app
shows "Organisation key expired: organisation features stop on ..."); then
they stop. Scans and fixes are never affected. From 30, 7 and 1 days before a
key ends, the app's notification centre says so once each.

## The ledger: trial keys only

A trial key must not be restarted by reinstalling. For that, and only for
that, the agent keeps a ledger: the latest time it has seen and, for each
trial key, when it was first installed. It is kept in two places and merged
(latest time, earliest install):

| Copy | Removed by |
|---|---|
| `state/licence-ledger.json` in the data folder | an uninstall that deletes data (MSI `PURGE_DATA=1`, Inno `/PURGEDATA=1`, `apt purge`) |
| Windows: `HKLM\SOFTWARE\Akhund Baba\Al-Khandaq Licence`, value `Ledger` | nothing: no installer writes or removes this key |
| Linux: `/var/lib/khandaq-licence/ledger.json` | nothing: not part of the package, so `apt purge` leaves it |

So after an uninstall, even with "delete data", a reinstall and the same trial
key gives "it was first installed on this computer on ... and ran out on ...;
reinstalling does not restart it". While a trial key is loaded, a clock found
more than 2 days behind the recorded time is `clock_back` and the organisation
features wait until the clock is right; a trial key cannot be installed while
the clock is behind the mark either.

**The ledger never touches a home user, and never touches a fix:**

- With no key, the agent writes no ledger, does not compare the clock, and is
  never `clock_back`. A ledger left behind by an earlier trial is ignored.
- A fixed-date key is not a trial: no activation is recorded and the clock
  mark does not apply to it. Its own dates are its limit (turning the clock
  back to before `issued` fails as `not_yet_valid`).
- Whatever the ledger says, fixes run. `clock_back` and `expired` only close
  the organisation features.

Limits, honestly: an administrator who deletes both copies, or reinstalls the
operating system, gets a fresh ledger (a new OS install also gets a new machine
code). A trial key without `--machine` can be installed on several computers,
each getting its own period. Keep a record of who got which key (`index.csv`)
and keep trial periods short. A fixed-date key can be revived by turning the
clock back to inside its dates; that is accepted, since such keys go to named
organisations.

**Support case, clock set far ahead by mistake (trial key installed):** the
mark stays at that future time and the state stays `clock_back`. An
administrator clears it by deleting both ledger copies and restarting the
agent; that also forgets activations, so only do it for a machine you trust.
Fixes work throughout.

## Moving a key: motherboard swap, new disk, new computer

A machine-bound key names the machine code, a hash of the operating
system's machine id (`MachineGuid` under `HKLM\SOFTWARE\Microsoft\Cryptography`
on Windows, `/etc/machine-id` on Linux). It is not tied to the motherboard,
CPU, disk serial or MAC address. So:

| What happened | Machine code | What to do |
|---|---|---|
| Motherboard, CPU, RAM or network card replaced, same Windows/Ubuntu installation | unchanged | Nothing. The key keeps working. (Windows may ask to reactivate; that is Microsoft's, not ours.) |
| Disk moved to a new computer, or cloned to a new disk, same installation | unchanged | Nothing for the moved disk. A clone that keeps running on the old computer too shares the code: the customer needs a second key for it, and should reset the clone's machine id (Sysprep `/generalize`, `systemd-machine-id-setup`). |
| Windows or Ubuntu reinstalled (also after a board swap that forced a reinstall) | **new** | Transfer, below. |
| Linux machine id reset (`rm /etc/machine-id && systemd-machine-id-setup`) | **new** | Transfer, below. |
| Key moved to a different computer on purpose | **new** | Transfer, below. |

**Transfer** (info@akhundbaba.af):

1. On the new or reinstalled computer, install Al-Khandaq and read the new
   machine code: Settings > Licence, or `khandaq licence`. Everything on that
   computer works meanwhile; only the organisation features wait.
2. The customer sends the licence id (`licence_id`, shown in Settings >
   Licence or in the old `.lic` file), the old and the new machine code, and
   the reason (board swap with reinstall, new computer, reinstall).
3. Akhund Baba issues a new key for the new machine code with the **same
   expiry date** as the old one (`--until <old expiry>`, never `--days`, so a
   transfer never extends a period) and the same licensee and features, and
   records the transfer next to the old key in `index.csv` (old id, new id,
   date, reason). The old key is not revoked (there is no revocation list
   yet, see below): it simply cannot run on any other machine code.
4. The customer installs the new key: Settings > Licence, `khandaq licence
   install`, or `LICENCE_KEY=` on the MSI command line.

Trial keys bound to a machine: issue the transfer with `--until` set to the
date the original ran out (its activation date plus its days, from the old
machine's ledger in Settings > Licence or the diagnostics bundle), so the
anti-reinstall rule above is not undone by a transfer. Keys without a machine
code need no transfer.

## In the app and the CLI

Settings > Licence says "Free and open source", has a **Donate** button, and
lists the organisation features as optional with **Enter organisation key**
and **Contact Akhund Baba** (info@akhundbaba.af). Nothing in the app, the tray
or the CLI says that fixes need a licence.

The donation address lives in one place, `khandaq_core::ipc::DONATE_URL`
(default `https://akhundbaba.af/al-khandaq/donate`). The app opens it by the
link name `donate` (`crates/khandaq-app/src/locale.rs`), and `khandaq licence`
prints it.

## Development

Tests generate a process-local signing key on first use and explicitly trust its
public half through the test configuration. They do not read a committed private
key. That key is temporary: licences made in one test process do not carry over
to another process or to a normal app run.

Ordinary debug builds retain the legacy development public key for compatibility.
No private half is needed to build or test the project. Local scans and fixes
do not need any organisation licence key.

Ordinary release builds (`cargo build --release`, as used by packaging) trust only
release keys. The `dev-key` feature enables generated test-key trust even in
release-mode tests; enable it only through dev-dependencies, never for a shipped
package. The packaging release checker rejects it in normal dependencies.

Adding an organisation feature (Wave 8): at the point where the feature is
entered, call `shared.licence.require_feature(khandaq_licence::feature::ORG_...)`
and return its error, or branch on `has_feature`. Never put a licence check in
front of anything a single computer does. In the app, set `built: true` for
the feature in `ORG_FEATURES` (`ui/js/screens/licence.js`).

## Not done yet

- **Fleet, central policy and the mirror tool** are not built; their flags and
  the check exist for Wave 8.
- **Fleet renewal.** Once the fleet client is wired, the fleet server can push
  renewed keys to enrolled machines.
- **Revocation.** There is no revocation list; a key stops at its expiry.
  Keep expiry dates short.
