# Al-Khandaq

Al-Khandaq (الخندق, "the trench") is a continuous endpoint security agent for
Windows 10/11, Windows Server and Ubuntu, written in Rust. It checks
hardware/firmware, OS, software and network state, scores the machine, and
tells the user whether it is safe. Brand and UX: `design/`.

> **Fleet console: preview.** In 1.0 the fleet console (`khandaq-fleet`) is a
> preview. The agent does not report to it yet; reporting will be wired in a
> later release with privacy safeguards.

Source license: GPL-3.0-only for the endpoint and shared crates; AGPL-3.0-only
for the fleet server. See [LICENSING.md](LICENSING.md) for scope and third-party
exceptions. Published by Akhund Baba Software Development Services, Afghanistan.
The two co-founders share equal project authority and jointly approve licensing.

Contributions: [CONTRIBUTING.md](CONTRIBUTING.md). Project decisions:
[GOVERNANCE.md](GOVERNANCE.md). Brand use: [TRADEMARKS.md](TRADEMARKS.md).
Support: info@akhundbaba.af.

## Layout

| Crate | Purpose |
|---|---|
| `khandaq-core` | `Check` trait, `Finding` model, runner (panic/error isolation), score and verdict |
| `khandaq-hardware` | TPM, Secure Boot (incl. 2023 cert rollout), VBS/HVCI, CPU mitigations, DMA protection |
| `khandaq-os` | Defender, BitLocker, Windows Update, accounts, hardening baselines, persistence |
| `khandaq-software` | Installed software inventory, known-exploited vulnerabilities, browser extensions |
| `khandaq-network` | Listening ports, firewall, Wi-Fi security, DNS, proxy, root certificates, remote access exposure |
| `khandaq-cli` | `khandaq scan` / `khandaq list` one-off front end |
| `khandaq-agent` | Background service (Windows service / systemd): scheduler, history, IPC, webhooks |
| `khandaq-tray` | Per-user tray icon and desktop notifications |
| `khandaq-fleet` | Fleet console (**preview** in 1.0): HTTPS server and admin web UI (`crates/khandaq-fleet/docs/DEPLOY.md`) |
| `khandaq-fleet-client` | The agent's fleet reporter: enrollment, queued uploads, command polling |
| `khandaq-fleet-proto` | Wire types shared by the fleet server and client |

Checks live in the domain crates; `khandaq-core` also defines `Action` (plan →
approve → apply fixes, audited) and `Monitor` (real-time watchers).

Each domain crate exposes `pub fn checks() -> Vec<Box<dyn Check>>`; the CLI and
agent collect them all.

The public website lives in its own repository,
[khandaq-website](https://github.com/AkhundBaba/khandaq-website). It builds
from copies of this repository's docs, legal drafts, changelog and screenshots,
taken at a release tag with its `tools/sync-content.mjs`, so keep the headings
of `docs/user-guide.md`, `docs/admin-guide.md` and `docs/privacy-connections.md`
stable.

## Build and run

Use the Rust toolchain pinned in `rust-toolchain.toml` (installed automatically
by rustup). Windows builds need the MSVC C++ build tools and Windows SDK; macOS
builds need Xcode command line tools. On Ubuntu, the desktop app also needs
`libwebkit2gtk-4.1-dev`, `libsoup-3.0-dev`, `libayatana-appindicator3-dev`,
`librsvg2-dev` and `pkg-config`. See `.github/workflows/ci.yml` for platform checks.

Ordinary builds and tests require no production signing keys, organisation keys
or licensed fonts. Tests generate their own temporary licence signing key. Without
separately supplied licensed fonts, the UI uses the bundled fallback fonts.
Producing official signed installers is a separate release process.

```
cargo build
cargo test
cargo run -p khandaq-cli -- list
cargo run -p khandaq-cli -- scan            # problems only
cargo run -p khandaq-cli -- scan -v         # everything
cargo run -p khandaq-cli -- scan --domain os --json
```

Run from an elevated terminal for checks marked `[admin]`. Exit code: 0 safe,
1 at risk, 2 critical, 3 incomplete; 64 for a command-line usage error.

## Writing a check

See `crates/khandaq-os/src/reboot.rs` for the reference example and the module
docs in `crates/khandaq-core/src/lib.rs` for conventions. In short:

- Ids are `<domain>.<area>.<name>` (`hw.`, `os.`, `sw.`, `net.`), stable forever.
- Checks are strictly read-only.
- One finding per inspected item; return a `Pass` finding when all is well.
- Unknown state is `Status::Error` / `NotApplicable`, never a guess.
- Windows-only code sits behind `#[cfg(windows)]` with a non-Windows fallback
  so the workspace still compiles elsewhere.
- Unit-test parsing and decision logic with fixed inputs; keep live system
  calls thin.

## Dependency and licensing policy

Third-party dependencies require provenance and license review. The existing
deny.toml allowlist remains conservative; do not broaden it without review.
Downloaded rules and data feeds retain their own terms and must be checked before
redistribution. The licenses of the first-party code do not override those terms.
Preserve notices and release SBOMs. See [LICENSING.md](LICENSING.md).
