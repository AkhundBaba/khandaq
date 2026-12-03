# Al-Khandaq updates: self-update and the content channel

Status: implemented (crates `khandaq-update`, `khandaq-publish`, agent module
`selfupdate`, `khandaq-av::content`). Release builds stay inert until the
offline keys exist: with `crates/khandaq-update/keys/release.pub` empty the
agent never self-updates, and with `content.pub` empty it takes no content
bundles (the pinned YARA Forge download remains the fallback). The release
runbook is in `docs/admin-guide.md`, section 21.

This document is the contract between the agent and the publishing
pipeline (session 7A). Every file format below is exact: field names,
domain strings and limits are what `khandaq-update` checks.

## Goals

- A compromised server, mirror or TLS connection cannot ship code or rules:
  only manifests signed by an offline key are accepted, and every file is
  checked against the signed manifest, again right before it is installed.
- No downgrade, replay or freeze: a validly signed old manifest cannot roll
  an agent back, and a mirror cannot hide a newer release for more than
  about a week (the timestamp role). CVE-2026-95625 was an updater that
  signed only the binary, so the version could be swapped.
- A stolen key cannot lock the owner out: retiring a pinned key needs the
  offline recovery key or two pinned keys.
- Reinstalling the agent does not reset what it has seen (a second trust
  ledger outside the data folder).
- Every update can be rolled back, and every step is audited.
- Managed fleets keep control: `[update] enabled = false`, `mode = "notify"`,
  a mirror for air-gapped networks, and offline bundles.

## Roles and keys (TUF-lite)

| Role | Signs | Where the private key lives | Pinned public keys | Signature prefix | Lifetime of what it signs |
|---|---|---|---|---|---|
| **release** (targets) | release manifests | offline signing machine | `keys/release.pub` | `KQM1` | up to 365 days |
| **content** (targets) | content manifests | the content pipeline (7A); a leaked content key changes rules, never code | `keys/content.pub` | `KQM1` | up to 365 days |
| **timestamp** | `timestamp.json` for both kinds, every channel | online (CI), refreshed daily | `keys/timestamp.pub` | `KQT1` | at most 8 days (CI uses 7) |
| **recovery** | key-rotation statements only, never a manifest or timestamp | offline, stored apart from the release key (different person or safe) | `keys/recovery.pub` | (in `KQK2` lines) | n/a |

All keys are Ed25519 in the `khandaq-licence` key format (`KQS1` files),
made with `khandaq-publish keygen --kind <role>`. Each `.pub` file in
`crates/khandaq-update/keys/` holds one standard-base64 public key per line,
`#` comments allowed. A key id is the first 8 hex digits of SHA-256 over the
32-byte public key (`PublicKey::id`). No key may appear in two roles, and no
update key may be a licence or release-file key (a unit test enforces it).

A release build (`KHANDAQ_RELEASE_BUILD=1`) fails when any of
`release.pub`, `content.pub`, `timestamp.pub`, `recovery.pub` is empty, and,
for a Windows target, when `keys/authenticode.sha256` is empty (see
"Package signatures").

Clients accept a manifest only when **both** verify:

1. the **targets manifest** (`manifest.json` + `manifest.json.sig`), signed
   by a trusted key of its kind;
2. the **timestamp** (`timestamp.json` + `timestamp.json.sig`), signed by a
   trusted timestamp key, unexpired, and naming exactly that manifest
   (sequence, size and SHA-256).

The offline key therefore only signs when something changes (a release, a
rollout step, a halt); CI refreshes freshness every day with the online
timestamp key. A stolen timestamp key alone can at most hold agents on the
newest manifest they already accept (it cannot sign targets, and sequence
numbers never go down); a stolen targets key without the timestamp key
cannot get a manifest accepted either.

## Channel layout

| Kind | Under the base URL |
|---|---|
| release | `<channel>/manifest.json`, `<channel>/manifest.json.sig`, `<channel>/timestamp.json`, `<channel>/timestamp.json.sig`, packages under `<channel>/<version>/` |
| content | `content/<channel>/manifest.json(.sig)`, `content/<channel>/timestamp.json(.sig)`, files under `content/<channel>/` |

The base URL is `[update] url` (default `https://downloads.al-khandaq.com/al-khandaq`)
or `[update] mirror` (https, http, a folder or a UNC path with the same
layout). Plain-http mirrors are allowed on purpose (internal mirrors without
TLS): nothing fetched is trusted before its signature and hash check.

**Upload order** (so no agent ever sees a timestamp naming a manifest that is
not there yet): artifacts first, then `manifest.json.sig` and `manifest.json`,
then `timestamp.json.sig` and `timestamp.json` last.

## Targets manifest (schema 2)

```json
{
  "schema": 2,
  "kind": "release",
  "channel": "stable",
  "sequence": 42,
  "issued_at": "2026-11-04T10:00:00Z",
  "expires_at": "2027-05-04T10:00:00Z",
  "version": "1.1.0",
  "min_version": "1.0.0",
  "security": true,
  "rollout": { "percent": 10, "halt": false },
  "notes": "Short notes for the update card",
  "artifacts": [
    { "path": "1.1.0/AlKhandaq-1.1.0-x64.msi", "size": 18874368, "sha256": "…",
      "platform": "windows-x86_64", "package": "msi", "authenticode_subject": "Akhund Baba" },
    { "path": "1.0.0/AlKhandaq-1.0.0-x64.msi", "size": 18800000, "sha256": "…",
      "platform": "windows-x86_64", "package": "msi", "version": "1.0.0" }
  ]
}
```

- `schema` must be 2. Schema 1 (no timestamp role) is refused: no agent
  with schema 1 was ever released with keys.
- `sequence`: strictly increasing per kind and channel; any re-sign (new
  rollout, halt, notes) takes a new number.
- `expires_at - issued_at` at most **365 days**. Freshness comes from the
  timestamp, so the offline key no longer has to re-sign every month; sign
  for 90-180 days and re-sign when you next touch the channel anyway.
- `security` (new, optional, default `false`): the release fixes a security
  problem. Home installations install such releases automatically in the
  next maintenance window (see "Install policy").
- Content manifests have `"kind": "content"`, a label as `version`
  (`2026.11.04.1`) and artifacts with `role` (`rules`, `ioc`, `kev`, `epss`,
  `osv`, `loldrivers`, `attribution`, `notice`, `sigma`), `license` and
  `source`. `security` is ignored for content.
- An artifact with its own `version` is the previous release's package,
  offered for rollback.
- A content artifact may carry `encoded` (since 1.0.3): the same file
  stored encoded, for bundles, mirrors and signing machines. See "Encoded
  rules on disk".
- Unknown fields are ignored (a newer publisher may add optional ones);
  anything that changes meaning bumps `schema`.

Vulnerability data roles (installed into the feed cache, used offline):

| Role | File | Used by | Licence |
|---|---|---|---|
| `epss` | FIRST's daily CSV (`#model_version...,score_date:...`, then `cve,epss,percentile`); `score_date` counts for its age | `sw.vuln.apps` ranking | FIRST EPSS usage terms |
| `osv` | JSON array (or `{"vulns": [...]}`) of OSV-schema records for the products in `khandaq-software/src/vulns/catalog.rs`; `affected[].package` is `{"ecosystem": "CPE", "name": "<vendor>:<product>"}` or a real OSV package (`Bitnami`/`node`...); optional `database_specific.cvss` and `.kev`; the wrapped form may carry `"generated": "<RFC 3339>"`, and the older of that date and the install time is its age. Younger than 14 days, it replaces NVD lookups; older, it is still used offline with an "out of date" warning | `sw.vuln.apps` | CC-BY-4.0 / per source |
| `loldrivers` | LOLDrivers `drivers.json` as published (reduced to a hash index on install) | `sw.drivers.vulnerable` | Apache-2.0 |

### `manifest.json.sig`

```text
# Al-Khandaq update signature (Ed25519), release manifest, key 1a2b3c4d
KQK2.<base64url(rotation JSON)>.<base64url(signature)>[.<base64url(signature)>…]   (0..8)
KQM1.<base64url(Ed25519 over "khandaq-update-manifest-v1\0" + kind + "\0" + manifest bytes)>   (1..n)
```

`kind` is `release` or `content`. The signature covers the exact bytes, so
version, channel, sequence, expiry, rollout, halt flag, security flag and
every hash are signed together, and a content signature never passes as a
release one. `KQK2` lines here may only rotate keys of the manifest's role.
Comment lines start with `#`; blank lines are ignored; any other line is an
error. base64url is without padding.

## Timestamp (schema 1)

`timestamp.json`, next to the manifest it names:

```json
{
  "schema": 1,
  "role": "timestamp",
  "for": "release",
  "channel": "stable",
  "sequence": 1731405600,
  "issued_at": "2026-11-12T10:00:00Z",
  "expires_at": "2026-11-19T10:00:00Z",
  "manifest": { "sequence": 42, "size": 1234, "sha256": "<64 lower-case hex>" }
}
```

- `for` is `release` or `content`; `channel` as in the manifest.
- `sequence`: strictly increasing per kind and channel, independent of the
  manifest's (CI can use the Unix time in seconds of the signing run).
  Lower is refused; the same number with other bytes is refused.
- `expires_at - issued_at` at most **8 days**; CI signs for 7 every day, so
  one or two failed runs never expire it. `issued_at` at most 24 h in the
  future (clock skew).
- `manifest`: the exact `manifest.json` bytes it vouches for. The agent
  refuses a manifest whose sequence, size or SHA-256 differs.
- At most 16 KiB; its signature file too.

`timestamp.json.sig`:

```text
# Al-Khandaq update timestamp (Ed25519), release, key 5e6f7a8b
KQK2.<…>   (0..8, timestamp-role rotations only)
KQT1.<base64url(Ed25519 over "khandaq-update-timestamp-v1\0" + for + "\0" + timestamp bytes)>   (1..n)
```

## Key rotation statements (`KQK2`)

A rotation adds keys to a role, retires keys, or (recovery only) resets a
role to its pinned keys. One statement per line, carried in the signature
file of the role it changes (`manifest.json.sig` for release and content,
`timestamp.json.sig` for timestamp), in sequence order:

```text
KQK2.<base64url(payload)>.<base64url(sig 1)>[.<base64url(sig 2)>…]
```

Each signature is Ed25519 over `"khandaq-update-key-rotation-v2\0" + payload`.
The payload:

```json
{
  "schema": 1,
  "role": "release",
  "sequence": 3,
  "issued_at": "2026-11-12T10:00:00Z",
  "expires_at": "2027-05-11T10:00:00Z",
  "add": ["<standard base64 Ed25519 public key>"],
  "retire": ["1a2b3c4d"],
  "reset": false
}
```

Rules (`khandaq_update::sig::KeyRing::apply_rotations`):

1. `role` is `release`, `content` or `timestamp` and must be the role of the
   file it is in. `recovery` keys are never rotated by statements: they
   change only with a release that pins new ones.
2. `sequence` is per role. A statement at or below the last one this agent
   applied is skipped (it was applied before, or a newer one superseded it),
   so statements can stay in signature files for months.
3. Expired statements (`now >= expires_at`) are skipped, not applied.
   `expires_at - issued_at` at most 400 days; `issued_at` at most 24 h ahead.
   This bounds how long a leaked statement can be replayed to agents that
   never saw it.
4. Every signature is checked against the trusted keys of the role (pinned
   plus learned, minus retired) and the pinned recovery keys. At least one
   must verify, or the whole file is refused.
5. `retire` and `reset` need **either** a recovery-key signature **or**
   signatures by two distinct **pinned** keys of the role (2-of-N, for when
   the owner pins more than one). A key that was only rotated in can add
   keys but can never retire anything, so a thief who rotates a key in
   cannot lock out the pinned (root) keys. `add` alone needs one trusted
   signature.
6. `reset` (recovery only): forget every learned key of the role except
   those in this statement's `add`. This is how the owner removes keys a
   thief added with a stolen key.
7. A retired key can never be added again; a recovery key can never be
   added to a role; at least one trusted key must remain after the
   statement, or it is refused.
8. Agents remember learned keys, retired key ids and the role's sequence
   (in both trust ledgers). The next release pins the new key and drops a
   retired one; then the statement can be removed from the signature files.

Planned rotation, release key: generate the new key; sign one statement
`add: [new]` with the old key (agents learn it); sign new manifests with old
and new keys while agents catch up; then a second statement `retire: [old]`
signed by the recovery key. Emergency (stolen release key): one statement
`retire: [stolen], add: [new], reset: true` signed by the recovery key, and a
release that drops the stolen key from `release.pub`.

## What the agent refuses (`khandaq_update::verify`, `decide_release`)

1. Manifest over 256 KiB, timestamp over 16 KiB, a signature file over
   16 KiB (all before parsing).
2. A rotation statement that breaks the rules above.
3. No `KQT1` line verifies against a trusted timestamp key, or no `KQM1`
   line against a trusted key of the manifest's kind. Nothing is parsed
   before its signature verifies.
4. Unknown `schema`; wrong `kind`, `for` or `channel`.
5. Timestamp: expired (online checks; see "Offline bundles"), issued more
   than 24 h in the future, valid longer than 8 days, sequence below the
   highest seen or reused with other bytes, or naming another manifest.
6. Manifest: `now >= expires_at`; `issued_at` more than 24 h in the future;
   valid longer than 365 days.
7. `sequence` below the highest accepted for that kind and channel, or the
   same sequence with different bytes.
8. Release `version` below the highest version ever accepted, or below the
   running version (no downgrade, ever).
9. Unsafe artifact paths (`..`, absolute, backslashes), bad hashes or sizes,
   duplicates, rollout above 100 %.

Then the decision: same version = up to date; running below `min_version` =
manual upgrade needed; `rollout.halt` = held everywhere (kill switch);
cohort at or above `rollout.percent` = held (an administrator may still
install from an offline bundle). The cohort is
`SHA-256("khandaq-cohort-v1\0" + install id + "\0" + channel)` mod 100:
stable per installation, uniform, and raising the percentage only adds
machines. Installations without an install id are in cohort 99.

## Trust state: two ledgers

What [`verify`] remembers (`TrustStore`, JSON) is kept twice:

- `state/update-trust.json` in the agent's data folder;
- a system copy no uninstall touches, mirroring the licence ledger:
  the `Trust` value (REG_SZ, the same JSON) of
  `HKLM\SOFTWARE\Akhund Baba\Al-Khandaq Updates` on Windows, and
  `/var/lib/khandaq-update/trust.json` (directory 0700, file 0600, root) on
  Linux and macOS, outside `/var/lib/khandaq`, which `apt purge` removes.

Both are read and **merged** before every check: per kind and channel the
higher manifest sequence (and its hash), the higher timestamp sequence, the
higher of the highest versions; per role the union of learned keys, the
union of retired ids and the higher rotation sequence. Both are written
after every accepted manifest. A reinstall, or deleting either copy, cannot
reset rollback, freeze or downgrade protection. A write failure of the
system copy is logged, never fatal.

```json
{
  "keys": { "release": { "learned": ["<b64>"], "retired": ["1a2b3c4d"], "sequence": 3 } },
  "channels": {
    "release/stable": {
      "sequence": 42, "manifest_sha256": "…", "highest_version": "1.1.0",
      "accepted_at": "2026-11-12T10:00:00Z",
      "timestamp_sequence": 1731405600, "timestamp_sha256": "…"
    }
  }
}
```

## Package signatures

On top of the signed manifest hash:

- **Windows** (`msi`, `exe`): a valid embedded Authenticode signature
  (WinVerifyTrust, no network) whose **leaf certificate SHA-256** is listed
  in `crates/khandaq-update/keys/authenticode.sha256` (one 64-hex thumbprint
  per line, `#` comments; list old and new certificate across a renewal).
  The subject CN is no longer what decides. `[update] publisher` and the
  manifest's `authenticode_subject`, when set, must match the CN as well
  (extra check). Release builds enforce the list: while it is empty they
  refuse every Windows package, and `KHANDAQ_RELEASE_BUILD=1` for a Windows
  target fails to build. Debug and `dev-updates` builds skip the pin when
  the list is empty; unsigned packages pass only there with
  `dev_allow_unsigned`.
- **macOS** (`pkg` for the desktop installation, `pkg-agent` for agent-only): Developer ID Installer signature trusted by
  `pkgutil --check-signature`, matching `publisher` (subject or team id).
  Publish each variant with its own package value for both the current and
  previous version. The installed binary checksum manifest identifies the
  variant, including during first installation before its receipt is committed.
  Receipts provide the fallback for installations without a usable manifest.
- **Linux** (`deb`, `rpm`): the signed manifest is the signature.
  `deb-desktop` is the app package (`khandaq-desktop`), published next to
  `deb` for the current and the previous version (see "The Linux app" below).

Get the thumbprint of the signing certificate with
`(Get-PfxCertificate cert.cer).GetCertHashString('SHA256')` or
`certutil -hashfile cert.cer SHA256`, lower-cased, no spaces.

## Self-update flow

1. Every `check_hours` (default 6, ±10 % jitter), and at once on "Check for
   updates", the agent fetches the release manifest and timestamp and
   verifies both. The proxy setting applies (`[network] proxy`).
2. A newer version shows in the app's "Update Al-Khandaq" card and as a
   toast, and is installed according to the install policy below.
3. Before installing, the package (and the N-1 package, if listed) is
   downloaded into `<data>\cache\update\<version>\` (inside the agent's
   locked-down data folder). Downloads resume: a partial
   `<name>.part` is continued with an HTTP `Range` request, retried up to 5
   times with backoff (2, 4, 8, 16 s; the server answering 200 instead of
   206 restarts the file). The file is checked against size and SHA-256 and
   its publisher signature (above).
4. Scheduled installs wait for the maintenance window (update settings;
   02:00-05:00 when none is set) and respect the metered and battery rules.
   Downloads ahead of time also skip metered connections and battery.
5. The service copies its executable to `<cache>\update\helper\` and starts
   it detached (`DETACHED_PROCESS`, breaking away from any job; on Linux a
   transient `systemd-run` unit) as `khandaq-agent update-run --plan …`. The
   plan carries each package's signed size and SHA-256.
6. The helper **re-hashes** the package against the plan's SHA-256 right
   before running the installer, and the N-1 package right before a
   rollback; on any mismatch it refuses and reports it. Then it runs the
   installer (`msiexec /i … /qn /norestart`, the Inno setup `/VERYSILENT`,
   `apt-get install -y --allow-downgrades`, `rpm -U --oldpackage`), and
   waits up to `health_timeout_secs` for the new version's heartbeat
   (`state/heartbeat.json`, written by every agent every 30 s).
7. No heartbeat: the helper removes the new MSI (MajorUpgrade refuses
   downgrades) and reinstalls N-1, then waits for the old version's
   heartbeat. With no N-1 package it reports the failure.
8. On success the package moves to `<cache>\update\installed\` as the next
   N-1. The result (`state/update-result.json`) is picked up by whichever
   agent runs next and written to the audit log and History.

Audit actions: `agent.update.install`, `agent.update.import`,
`agent.update.result`, `agent.content.apply`, `agent.content.import`,
`agent.content.rollback`. History events: `agent.update`, `agent.content`.

Self-update is off when `[update] enabled = false`, when no release key is
pinned, or when the agent was not installed from a package.

### The Linux app (`deb-desktop`)

`khandaq-desktop` depends on `khandaq (= its own version)`, so
`apt-get install -y` with the agent package alone removes it. From 1.0.4,
an agent installed from a `.deb` with the app installed
(`/var/lib/dpkg/info/khandaq-desktop.list`):

- stages the manifest's `deb-desktop` package of the new version (and of
  the running version, or the kept one, for rollback) along with `deb`;
- has the helper install both in one transaction
  (`apt-get install -y --allow-downgrades … khandaq_….deb khandaq-desktop_….deb`),
  roll both back together, and keep both (the app's in
  `installed/companion/`). Without a usable N-1 app package the agent
  still goes back alone, and apt removes the app;
- holds the update when the manifest has no `deb-desktop` package, rather
  than remove the app. Agent-only installations are unchanged.

Agents up to 1.0.3 install the agent package alone and do not know
`deb-desktop` (they select `deb` and ignore it). Upgrading such an agent
removes the app; the new agent sees that in `/var/log/apt/history.log` (the
last transaction that touched `khandaq-desktop` removed it while upgrading
`khandaq` to the running version with the updater's command, from
`<cache>/update/`) and, at its first check, installs the running version's
`deb` and `deb-desktop` packages from the verified manifest, once per
version. Removing the app by hand is left alone.

### Install policy (`[update] mode`)

| `mode` | Meaning |
|---|---|
| `notify` | Show the update and wait for an administrator ("Install now" / "Install tonight"). |
| `security` | Releases with `"security": true` are scheduled for the next maintenance window ("tonight") on their own; other releases notify. |
| `auto` | Every release is scheduled for the next maintenance window. |

When `agent.toml` does not set `mode`, the default depends on who manages
the computer: **home** installations (no organisation policy from Group
Policy/ADMX, Intune or `/etc/khandaq/policy.d`, and no `[fleet]` section) use
`security`; **managed** ones keep `notify`. The status (`self_update_status`
`mode`) shows the mode in effect.

### Staleness

If the update source answers (the agent is online) but no release manifest
and timestamp have verified for **14 days**, the agent raises the finding
`agent.update.stale` (Medium, warn: a mirror or network may be withholding
updates, or publishing has stopped) and sets `stale_since` in
`self_update_status`, which the app shows on the update card. "Online"
means the source returned something (even a file that failed to verify)
within the last 2 days; a machine that is simply offline gets no finding.
A successful check or an imported bundle clears it. Self-update turned off
means no finding.

## Channels: `stable` and `beta`

The channel is `[update] channel` (letters, digits, dashes; default
`stable`). It selects both `<channel>/` (releases) and `content/<channel>/`
(content). Each channel has its own sequences, timestamp, cohorts and
highest version.

- **stable**: what every installation gets by default.
- **beta**: release candidates and early content. Opt in with
  `channel = "beta"` in `agent.toml` (or a policy). A beta agent never
  goes below the highest version it accepted on `beta`; switching back to
  `stable` keeps it on the newer beta version until stable passes it (no
  downgrade, ever).

Publishing end to end:

1. Release candidate: `khandaq-publish release --channel beta …` (offline),
   then `khandaq-publish timestamp --dir <out>/beta …` (CI), upload in the
   order above.
2. Widen or halt on beta with `resign --rollout` / `--halt` (offline) and a
   fresh timestamp.
3. Promote: sign the same packages again with `release --channel stable`
   (its own sequence, usually starting at `--rollout 10`), timestamp,
   upload. Packages may be shared on the server; their paths are relative to
   the channel directory, so copy them under `stable/<version>/` too.
4. CI signs a new `timestamp.json` for every channel and kind every day,
   whether or not anything changed.

Rollout and halt are tested in `khandaq-update` (cohort, percent, halt,
resume) and end to end in the mirror test.

## Content flow

1. With every check, the content manifest and its timestamp are fetched
   and verified with the content and timestamp keys; the rollout hold and
   `min_version` apply.
2. A bundle with a sequence at or below the live one is skipped; one that
   was rolled back is not applied again.
3. Every file is fetched and checked (size, SHA-256); unknown roles are
   refused.
4. `khandaq_av::content::stage` writes the files into a new staging folder,
   test-compiles the licence-filtered rules alone and next to the built-in
   rules (a clash or compile error refuses the bundle), checks the IOC lists
   parse, and writes the rules' attribution index (per-rule author, source
   and licence).
5. `activate` renames the folder into place and switches `current.json` in
   one rename; the previous bundle is kept, older ones are removed; the
   engine reloads. The KEV snapshot becomes the cached catalogue for
   `sw.vuln.kev`.
6. `khandaq feeds rollback` (or the Protection screen) points back at the
   previous bundle.

`av.rules.status` reports the bundle's age (warning after 7 days);
`av.rules.update` (pinned YARA Forge download) only runs when no bundle is
live.

## Offline bundles

Both are zip files (stored or deflate). The zip is only a container: trust
comes from the signed manifest and timestamp, checked exactly as online,
and every file is checked against its size and SHA-256 before use. Entries
the manifest does not list are ignored.

| File | Command | Holds |
|---|---|---|
| `<name>.kqbundle` | `khandaq feeds import <file>` | content: `manifest.json`, `manifest.json.sig`, `timestamp.json`, `timestamp.json.sig`, every artifact at its manifest path |
| `<name>.kqrelease` | `khandaq self-update import <file> [--tonight]` | release: the same four files, plus the packages for one or more platforms (and the N-1 packages) at their manifest paths |

Build them with `khandaq-publish bundle --dir <channel dir> --out <file>`
(after `timestamp`), optionally `--platform windows-x86_64` to keep a
`.kqrelease` small. Packages of other platforms may be left out; the agent
only needs its own.

An import checks the timestamp's signature and that it names the manifest,
but not its expiry: freshness protects against a network withholding
updates, which does not apply to a file an administrator carries in, and
air-gapped sites may import a bundle weeks after it was built. The
manifest's own expiry, the sequence numbers and the no-downgrade rule apply
as online. A release import ignores the rollout cohort (the administrator
chose it) but not a halt or `min_version`, verifies the package's publisher
signature, and installs now (or tonight with `--tonight`) through the same
helper, with rollback. Administrators only.

## Encoded rules on disk (since 1.0.3)

YARA rule text quotes the malware it detects, and Microsoft Defender
quarantines a plain rules file as malware (`Trojan:Python/RemoteShellExec.Z!MTB`
for the Forge core set), or blocks opening it (error 225). Agents from 1.0.3
keep their installed rules encoded (`khandaq_av::updater::encode_rules`,
`yara-rules-core.kqr`). Every other place a Windows disk can hold content
files needs the same: `.kqbundle` files (wherever an administrator keeps
them), mirror folders, and the publisher's own working tree.

### Choice: plain online, encoded everywhere else, both named in one manifest

Agents already deployed (macOS 1.0.0 and 1.0.2) refuse unknown roles, read
the rules artifact at its `path`, and require it to be UTF-8 text matching
its signed SHA-256. A new role, a new path or an encoded body would make them
refuse every later bundle. They also ignore unknown manifest fields. So:

- The `rules` artifact keeps `path: rules/forge.yar` with the size and
  SHA-256 of the **plain** text, and the update server keeps serving that
  plain file. Agents download it into memory only, so online it never
  touches a disk.
- The artifact also carries a signed `encoded` object naming the encoded
  copy:

  ```json
  { "path": "rules/forge.yar", "size": 4123456, "sha256": "<plain>", "role": "rules", …,
    "encoded": { "encoding": "kqrules1", "path": "rules/forge.kqr", "size": 4123496, "sha256": "<encoded>" } }
  ```

  Old agents ignore it. Agents from 1.0.3 prefer it: they fetch (or read
  from the bundle) `encoded.path`, check its size and SHA-256 against the
  signed `encoded` entry, only then decode it in memory, and check the
  decoded text against the artifact's own signed size and SHA-256 as well.
  If the encoded file is not there (an older mirror), they take the plain
  `path` as before. An `encoding` the agent does not know is ignored the
  same way, so a later format needs no schema bump.
- `.kqbundle` files and mirrors carry **only** the encoded file (the plain
  path is absent). The manifest is unchanged, so they verify exactly like
  the online channel, and the agent hands the same decoded text to
  `khandaq_av::content::stage`: an import, a mirror and an online download
  end in the same on-disk state (the store writes `yara-rules-core.kqr`).
- The schema stays 2: nothing changes meaning for an old agent.

Format `kqrules1` (the same bytes `encode_rules` writes): the 8 bytes
`KQRULES1`, the SHA-256 of the plain text (32 bytes), then the text XORed
with the xorshift64* keystream (state `0x9E3779B97F4A7C15`; per step
`s ^= s >> 12; s ^= s << 25; s ^= s >> 27`, output
`(s * 0x2545F4914F6CDD1D) mod 2^64` as 8 little-endian bytes). It is not
secrecy (the key is in every copy of the program) and adds no trust: trust
comes from the signed hashes of both forms. Encoding is deterministic, so
the publisher can name both hashes; `crates/khandaq-publish/scripts/kqrules.py`
implements it for the Python tooling and both sides test the same vector.

`validate_artifacts` checks `encoded` like an artifact: safe path, distinct
from every other path in the manifest, 64 lower-case hex digits, size in
range.

### Who writes what

| Where | Plain rules text on disk | Encoded |
|---|---|---|
| update server (`content/<channel>/rules/forge.yar`) | yes (old agents need it) | `rules/forge.kqr` next to it |
| `khandaq-publish content --out` (signing machine) | no | `rules/forge.kqr` |
| `fetch_feeds.py` | no | `forge/yara-rules-core.kqr` |
| `publish_content.py` upload | decoded in memory, uploaded from memory (`aws s3 cp -`); a dry-run folder on Windows skips it | uploaded |
| `.kqbundle` (`khandaq-publish bundle`) | no (`--legacy-plain` adds it, for pre-1.0.3 agents; build those off Windows) | yes |
| `mirror.py` | no, and a plain copy left by an older export is removed (`--legacy-plain` keeps one, for pre-1.0.3 agents) | yes |
| agent store | no | `yara-rules-core.kqr` |

A content manifest published before this change has no `encoded` entry;
bundles and mirrors of it still hold the plain file (nothing else verifies).

Pre-1.0.3 agents on a mirror or importing a bundle need the plain file: use
`--legacy-plain` for them, on a machine whose antivirus does not take it.
Online they need nothing.

## Development and testing

`[update] dev_release_keys`, `dev_content_keys`, `dev_timestamp_keys`,
`dev_allow_unsigned` and `dev_simulate_install` work only in debug builds or
with the `dev-updates` feature; release builds refuse an `agent.toml` that
sets them. Unit tests generate keys at run time; no private update key is
committed.

`crates/khandaq-agent/src/selfupdate/mirror_tests.rs` builds a folder
mirror with throwaway keys and dummy packages and runs a full upgrade
(1.0.0 to 1.1.0) and a failed upgrade that rolls back to N-1 (1.1.0 to
1.2.0 and back), through the real fetch, verification, download, staging
and helper code. The installer and the agent's heartbeat are simulated (no
MSI or .deb is installed); see the test's header.
