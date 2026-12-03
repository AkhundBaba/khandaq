# Al-Khandaq

**Practical security posture checks for Windows, Linux, and macOS.**

Al-Khandaq (الخندق, “the trench”) is an open-source endpoint security application from **Akhund Baba Software Development Services**. It checks a computer’s hardware, operating system, installed software, and network configuration; explains what needs attention; and helps an administrator review and apply supported fixes.

[![CI](https://github.com/AkhundBaba/khandaq/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/AkhundBaba/khandaq/actions/workflows/ci.yml)
[![Rust](https://img.shields.io/badge/Rust-2024%20edition-orange?logo=rust)](https://www.rust-lang.org/)

**[Website](https://www.al-khandaq.com/)** · **[Downloads](https://www.al-khandaq.com/download/)** · **[User guide](docs/user-guide.md)** · **[Admin guide](docs/admin-guide.md)** · **[Report a vulnerability](SECURITY.md)**

![Al-Khandaq desktop overview using demonstration data](docs/presentation/shots/overview.png)

*The screenshot shows demonstration data; it is not a live system or a promise of any particular scan result.*

## What it does

- **Checks four areas:** hardware and firmware, operating-system security, installed software, and network exposure.
- **Explains findings:** presents a score and verdict, prioritizes issues, and describes what a person can do about them.
- **Supports reviewed fixes:** an administrator can inspect a proposed change before approving it. Changes are audited; the application does not silently apply fixes.
- **Includes malware scanning:** scans files with YARA-X rules, can watch selected folders, and supports quarantine. Platform capabilities differ; see the [user guide](docs/user-guide.md).
- **Provides more context:** maps selected findings to guidance such as ASD Essential Eight, Microsoft security baselines, CIS Ubuntu Benchmark, and MITRE ATT&CK.
- **Keeps privacy visible:** Al-Khandaq sends no telemetry or crash reports. Some optional lookups can send computer-related data when enabled; the [connection and privacy reference](docs/privacy-connections.md) lists what connects, why, and what is sent.

Al-Khandaq is **not a full endpoint detection and response (EDR) product**, and a safe result is not proof that a computer has never been compromised. Read [what it does and does not do](docs/user-guide.md#1-what-al-khandaq-does-and-doesnt-do) before relying on its findings.

## Platforms

| Platform | Project support |
|---|---|
| Windows 10/11 and Windows Server 2019 or later | x64 |
| Ubuntu 22.04, 24.04, and 26.04 | amd64 |
| macOS 11 or later | Apple silicon and Intel; consult the [macOS notes](docs/macos.md) and [parity status](docs/macos-parity.md) for current coverage and release limitations |

Installer availability and signing status can vary by platform and release. Check the [Downloads page](https://www.al-khandaq.com/download/) and the platform notes before installing. The [fleet console](crates/khandaq-fleet/) is a preview; the endpoint agent does **not** currently report to it.

## Try the command-line scanner

The CLI can run a one-off scan or list the available checks. Run it from the repository root with the pinned Rust toolchain:

```sh
cargo run -p khandaq-cli -- list
cargo run -p khandaq-cli -- scan
cargo run -p khandaq-cli -- scan -v
cargo run -p khandaq-cli -- scan --domain os --json
```

Run from an elevated terminal for checks that require administrator privileges. The scan reports checks it cannot complete instead of treating unknown state as safe. See the [user guide](docs/user-guide.md) for the desktop app, installation, findings, and CLI details.

## Build from source

Install [Rust and rustup](https://www.rust-lang.org/tools/install); the repository pins its toolchain in [`rust-toolchain.toml`](rust-toolchain.toml). Platform prerequisites:

- **Windows:** MSVC C++ Build Tools and the Windows SDK.
- **Ubuntu/Linux:** for the desktop app, install `libwebkit2gtk-4.1-dev`, `libsoup-3.0-dev`, `libjavascriptcoregtk-4.1-dev`, `libayatana-appindicator3-dev`, `librsvg2-dev`, and `pkg-config`.
- **macOS:** Xcode Command Line Tools.

Then build and test the workspace:

```sh
cargo build --workspace --all-targets --locked
cargo test --workspace --locked --no-fail-fast
```

Ordinary builds and tests do not require production signing keys, organisation keys, or licensed fonts. Tests that need signing keys generate temporary ones. Official release packaging and signing are separate processes; see [packaging/README.md](packaging/README.md) and the [release documentation](docs/release-runbook.md).

## Project structure

| Component | Purpose |
|---|---|
| [`khandaq-core`](crates/khandaq-core/) | Finding model, check runner, scoring, verdicts, and action interfaces |
| [`khandaq-hardware`](crates/khandaq-hardware/), [`khandaq-os`](crates/khandaq-os/), [`khandaq-software`](crates/khandaq-software/), [`khandaq-network`](crates/khandaq-network/) | Hardware, operating-system, software, and network checks |
| [`khandaq-av`](crates/khandaq-av/) | Malware scanning, rules, and quarantine |
| [`khandaq-agent`](crates/khandaq-agent/) | Background service, scheduled checks, history, local IPC, and approved actions |
| [`khandaq-app`](crates/khandaq-app/) and [`khandaq-tray`](crates/khandaq-tray/) | Desktop interface, notifications, and system tray |
| [`khandaq-cli`](crates/khandaq-cli/) | `khandaq` command-line application |
| [`khandaq-fleet`](crates/khandaq-fleet/) | Preview fleet server and administration interface |

## Open source, licensing, and contributions

Most first-party source is licensed under **GPL-3.0-only**. The first-party fleet server and its frontend are licensed under **AGPL-3.0-only**. Third-party components, data, and downloaded rules may have separate terms. See [LICENSING.md](LICENSING.md), the license files, and release notices for the applicable details. The Al-Khandaq name and marks are addressed separately in [TRADEMARKS.md](TRADEMARKS.md).

Contributions are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) and [GOVERNANCE.md](GOVERNANCE.md) before opening a pull request. Contributions use the Developer Certificate of Origin; new commits should include your sign-off (`git commit -s`). Report security issues privately as described in [SECURITY.md](SECURITY.md), not in a public issue.

## Documentation and links

- [User guide](docs/user-guide.md) · [Administrator guide](docs/admin-guide.md) · [Feature overview](docs/features.md)
- [Privacy and network connections](docs/privacy-connections.md) · [Accessibility](docs/accessibility.md) · [SIEM integration](docs/siem.md)
- [Security policy](SECURITY.md) · [Contribution guide](CONTRIBUTING.md) · [Governance](GOVERNANCE.md)
- [Licensing](LICENSING.md) · [Changelog](CHANGELOG.md) · [Release notes](docs/)
- Questions: [info@akhundbaba.af](mailto:info@akhundbaba.af)
