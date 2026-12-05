# AGENTS.md

Instructions for AI coding agents (and humans) working in this repository.
Al-Khandaq is an endpoint security app for Windows, Linux and macOS: a
background agent that runs read-only posture checks, an antivirus, a Tauri
desktop app, a CLI, a tray, and a self-hosted fleet console. Rust workspace,
toolchain pinned in `rust-toolchain.toml`. Read `CONTRIBUTING.md` too; it wins
if this file and it disagree.

## Project map

| Crate (`crates/`) | Owns |
|---|---|
| `khandaq-core` | Check/Action/Monitor traits, findings, runner, scoring, remedies, framework mappings, expert layer, privacy connection registry |
| `khandaq-hardware` | `hw.*` checks: TPM, Secure Boot, VBS/HVCI, CPU mitigations, DMA |
| `khandaq-os` | `os.*` checks and actions: Defender, BitLocker, updates, accounts, hardening, persistence |
| `khandaq-software` | `sw.*` checks: inventory, vulnerable versions, browser extensions |
| `khandaq-network` | `net.*` checks: ports, firewall, Wi-Fi, DNS, proxy, hosts, certificates |
| `khandaq-devices` | `hw.*` device/privacy checks: camera/mic/location, USB/BadUSB, Bluetooth |
| `khandaq-remote` | Remote-access, RMM, monitoring and stalkerware detection |
| `khandaq-patch` | OS updates and app upgrades as approved actions |
| `khandaq-av` | `av.*`: YARA-X scanning, quarantine, real-time watch, Defender/clamd |
| `khandaq-agent` | The service: schedules, actions, monitors, history, local API, `registry.rs` (every check/action/monitor) |
| `khandaq-app` | Tauri 2 desktop app; UI is plain JS in `ui/` (see `crates/khandaq-app/AGENTS.md`) |
| `khandaq-cli` | `khandaq` command-line front end |
| `khandaq-tray` | Per-user tray icon and notifier |
| `khandaq-report` | Compliance evidence report (PDF/HTML/CSV) and its signature |
| `khandaq-update` | Signed update manifests, Ed25519 verification, rollout |
| `khandaq-licence` | Signed licence format and offline verification |
| `khandaq-time` | Stable UTC timestamps |
| `khandaq-fleet`, `-fleet-client`, `-fleet-proto` | Fleet console (**AGPL-3.0-only**), the agent's reporter, shared wire types |
| `khandaq-publish` | Release-side signing tool; offline machine only, never packaged |

Other top-level folders: `fuzz/` (separate cargo workspace), `packaging/`
(installers per OS), `tools/` (CI helper scripts), `docs/`, `design/`.
Everything except `crates/khandaq-fleet/` is GPL-3.0-only (`LICENSING.md`).

## Setup

- Rust: `rustup` installs the pinned toolchain on first use.
- Ubuntu: `sudo apt-get install -y libwebkit2gtk-4.1-dev libsoup-3.0-dev libjavascriptcoregtk-4.1-dev libayatana-appindicator3-dev librsvg2-dev pkg-config`
- Windows: MSVC build tools (Visual Studio "Desktop development with C++").
- macOS: Xcode command-line tools.
- Node 20+ only for the UI tests (no npm packages). Python 3 (stdlib only) for `tools/` and `packaging/` tests.

## Commands (exactly what CI runs, `.github/workflows/ci.yml`)

Run from the repository root. On Windows use `python` where CI says `python3`.

```sh
cargo fmt --all --check
(cd fuzz && cargo fmt --all --check)
cargo build --workspace --all-targets --locked
cargo test --workspace --locked --no-fail-fast
cargo test --release --locked -p khandaq-licence --test release_trust
cargo clippy --workspace --all-targets --locked -- -D warnings
node --test crates/khandaq-app/tests-js/*.test.mjs
python3 -m unittest discover -s tools -p 'test_*.py' -v
```

While iterating, test one crate: `cargo test -p khandaq-network --locked`.
Set `CARGO_PROFILE_DEV_DEBUG=line-tables-only` (as CI does) to keep `target/`
smaller. A full workspace build takes a while; run it in the background.

Other CI jobs, run only when you touch their area: detection eval
(`cargo test --release --locked -p khandaq-av --test detect_eval`), packaging
and release-script tests (`python3 -m unittest discover -s crates/khandaq-publish/scripts`,
`-s packaging/winget`), cargo-deny/audit, third-party notices
(`python3 -I crates/khandaq-app/licenses/gen_licenses.py` after a `Cargo.lock`
change, needs `cargo-about 0.9.3`), fuzzing (nightly), and installer tests.
Tests marked `#[ignore]` need admin/root or a real service; CI runs them on
disposable runners. Do not run them on your own machine.

The `/run-ci-locally` skill (`.claude/skills/run-ci-locally/SKILL.md`) walks
through these step by step.

## Code conventions

- `rustfmt.toml`: edition 2024, `max_width = 140`, `use_small_heuristics = "Max"`.
  Long lines and compact small items are the house style; do not reflow code by hand.
- Clippy with `-D warnings` is a gate. Do not add `#[allow]` without a reason comment.
- Module docs (`//!`) say what the file owns; doc comments explain why, not what.
- Checks keep their decision logic in plain functions over parsed input,
  unit-tested with fixed text. Only thin `#[cfg(windows)]` / `linux` / `macos`
  probes touch the live system. Tests never depend on the machine they run on.
- Checks are **read-only**. Anything that changes the system is an `Action`
  (`plan` then `apply`, only after approval, audited, reversible when possible).
- Check and action ids (`net.hosts.redirects`) are stable public interface:
  never rename one without a compatibility discussion.
- Use neutral host names, user names and paths in fixtures and tests.
- Prefer existing crates in `Cargo.lock`. A new dependency needs a reason in
  the PR, must pass `deny.toml`, and regenerates the third-party notices.

## Adding a check or action

Follow `.claude/skills/add-check/SKILL.md`. In short: a `CheckMeta` with a new
dotted id in the right domain crate, listed in that crate's `checks()`;
every finding carries `.key("sum.<id>...", &[..])`; `check.<id>`, `sum.*` and
`rem.*` strings in all three languages; mappings in `khandaq-core`
(`frameworks.rs`, `controls.rs`, `remedies.rs` as needed); unit tests on the
pure logic. `crates/khandaq-core/tests/i18n_coverage.rs` fails if a key or
translation is missing. New crates register in `khandaq-agent/src/registry.rs`.
Actions implement `khandaq_core::Action` and are listed in the crate's `actions()`.

## Translations: en + fa-AF + ps together

Every user-visible string ships in English, Dari (`fa-AF`) and Pashto (`ps`) in
the same change. Never add an English key alone.

- App, agent findings, tray menu: `crates/khandaq-app/ui/i18n/{en,fa-AF,ps}.json`
- Standalone tray: `crates/khandaq-tray/src/i18n.rs`
- Fleet console: `crates/khandaq-fleet/assets/i18n/{en,fa-AF,ps}.json`

Keep the same keys in the same order and the same `{placeholders}`. Dari and
Pashto are Afghan, not Iranian: follow `crates/khandaq-app/ui/i18n/REVIEW.md`
(word choices, letters to avoid, brand strings never re-translated). Mark
machine translations as such in the PR. See `.claude/skills/add-translation/SKILL.md`.

## Security rules

- Never commit private keys, tokens, passwords, certificates with private
  parts, real diagnostic bundles, customer data or live malware. Test malware
  is EICAR or built in memory by the tests.
- Key files in the repo are **public** halves only (`crates/khandaq-update/keys/`,
  `crates/khandaq-licence/keys/`, `packaging/keys/`). Do not edit them; key
  rotation is a maintainer task (`docs/release-runbook.md`).
- `crates/khandaq-licence/keys/dev.pub` is a public development key trusted by
  debug builds only. There is no private development key in the repo: tests and
  `dev-key` builds generate one per process. Release builds must trust only
  `release.pub` (`release_trust` test and `packaging/check-release.py`). Never
  add a fixture private key or weaken these checks.
- The fleet server's `--dev` mode writes `dev-cert.pem`/`dev-key.pem` into its
  data folder at run time. Never copy them into the repo.
- Licensed Bahij fonts (`ui/fonts/licensed/`) are git-ignored; never commit them.
- **No new network connection** without registering it in
  `crates/khandaq-core/src/privacy/connections.rs`, adding its
  `privacy.conn.<id>.*` strings, and regenerating `docs/privacy-connections.md`:
  `KHANDAQ_BLESS=1 cargo test -p khandaq-core --test connections`.
  That test fails when any source file opens a connection or names a web
  address the registry does not account for.
- New privileges, services, telemetry or data collection need explicit
  discussion in an issue first. Security vulnerabilities go to `SECURITY.md`,
  never to a public issue or PR.

## Commits and pull requests

- Every commit needs a DCO sign-off from the human submitter: `git commit -s`.
  An agent must not sign off on a person's behalf without that person's
  instruction, and never invents a name or email. CI (`DCO` workflow) rejects
  unsigned commits.
- Do not add AI co-author trailers or "generated by" lines; the human submitter
  is the author and certifies the work. Disclose substantial AI use in the PR
  template checkbox instead (see the AI policy in `CONTRIBUTING.md`).
- One focused change per PR. Describe user-visible behaviour, platforms
  affected, and the commands you ran. Keep docs and `CHANGELOG.md` in step.
- Changes only to root prose docs and `docs/*.md` take a lightweight CI path
  (`tools/ci-scope.py`); everything else, including this file, runs full CI.
- Do not edit workflows, signing, packaging keys, `deny.toml` or licence files
  unless the task is about them.
