<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="design/logo/kit/al-khandaq-horizontal-white.svg">
  <img src="design/logo/kit/al-khandaq-horizontal-black.svg" alt="Al-Khandaq" width="480">
</picture>

### Practical security posture checks for your computer

Check hardware, operating system, software, and network security. Understand what needs attention and what you can do about it.

[![CI](https://img.shields.io/github/actions/workflow/status/AkhundBaba/khandaq/ci.yml?branch=main&style=flat-square&label=CI)](https://github.com/AkhundBaba/khandaq/actions/workflows/ci.yml)
[![Endpoint license: GPL-3.0-only](https://img.shields.io/badge/endpoint-GPL--3.0--only-blue?style=flat-square)](LICENSING.md)
[![Fleet license: AGPL-3.0-only](https://img.shields.io/badge/fleet-AGPL--3.0--only-blueviolet?style=flat-square)](LICENSING.md)

**[Website](https://www.al-khandaq.com/)** · **[Download](https://www.al-khandaq.com/download/)** · **[User guide](docs/user-guide.md)** · **[Administrator guide](docs/admin-guide.md)** · **[Security policy](SECURITY.md)**

</div>

<p align="center">
  <img src="docs/presentation/shots/overview.png" alt="Al-Khandaq desktop overview showing demonstration security findings" width="1000">
</p>

<p align="center"><em>Demonstration data only — this screenshot is not a live system or a scan result.</em></p>

Al-Khandaq (الخندق, “the trench”) is an open-source endpoint security application developed by **Akhund Baba Software Development Services**. It runs checks locally and presents findings in a desktop app, background agent, and command-line tool.

## At a glance

- **Four areas:** hardware and firmware, operating system, installed software, and network configuration.
- **Actionable findings:** a score and verdict, plain-language explanations, and guidance for what to review.
- **Administrator-approved changes:** inspect a proposed fix before applying it; changes are audited and are not applied automatically.
- **Malware scanning:** YARA-X rules, selected-folder monitoring, and quarantine, with capabilities that vary by platform.
- **Privacy transparency:** no telemetry or crash reports; network connections and optional lookups are documented.

Al-Khandaq is not a full endpoint detection and response (EDR) product. A safe result is not proof that a computer has never been compromised. Read the [user guide’s scope and limitations](docs/user-guide.md#1-what-al-khandaq-does-and-doesnt-do) before relying on its findings.

## Quick start

### Install Al-Khandaq

Use the [official download page](https://www.al-khandaq.com/download/) and follow the platform-specific [installation instructions](docs/user-guide.md). Installer availability and signing status can differ between releases; check the information published with the specific download.

> **Security note:** Al-Khandaq runs a privileged background service. Download installers only from official project links and verify the checksums and signature information provided for that release.

### Run a scan from source

Install [Rust and rustup](https://www.rust-lang.org/tools/install). The repository pins its Rust toolchain in [`rust-toolchain.toml`](rust-toolchain.toml). From the repository root:

```sh
cargo run -p khandaq-cli -- list
cargo run -p khandaq-cli -- scan
cargo run -p khandaq-cli -- scan -v
cargo run -p khandaq-cli -- scan --domain os --json
```

Run from an elevated terminal for checks that require administrator privileges. See the [CLI section of the user guide](docs/user-guide.md) for additional commands and behavior.

## Supported platforms

| Platform | Architecture |
|---|---|
| Windows 10/11 and Windows Server 2019 or later | x64 |
| Ubuntu 22.04, 24.04, and 26.04 | amd64 |
| macOS 11 or later | Apple silicon and Intel; consult the [macOS notes](docs/macos.md) and [parity status](docs/macos-parity.md) for current coverage and release limitations |

Public package availability is release-specific. macOS packaging is subject to the project’s release approval process. Check the [Downloads page](https://www.al-khandaq.com/download/) for current installers.

## Privacy and behavior

- Al-Khandaq sends **no telemetry or crash reports**.
- The app does contact update and public data services. Optional checks may send computer-related information when enabled. The [privacy and connections reference](docs/privacy-connections.md) lists destinations, data, and controls.
- Fixes use a plan-and-approval flow; they are not silently applied. The [administrator guide](docs/admin-guide.md) describes the trust model and permissions.
- The [fleet console](crates/khandaq-fleet/) is a preview. The endpoint agent does **not** currently report to it.

## Build and test

In addition to the pinned Rust toolchain, install the platform prerequisites:

- **Windows:** MSVC C++ Build Tools and the Windows SDK.
- **Ubuntu/Linux:** for the desktop app, install `libwebkit2gtk-4.1-dev`, `libsoup-3.0-dev`, `libjavascriptcoregtk-4.1-dev`, `libayatana-appindicator3-dev`, `librsvg2-dev`, and `pkg-config`.
- **macOS:** Xcode Command Line Tools.

Build and test the Rust workspace:

```sh
cargo build --workspace --all-targets --locked
cargo test --workspace --locked --no-fail-fast
```

Ordinary builds and tests do not require production signing keys, organisation keys, or licensed fonts. Tests that need signing keys generate temporary ones. Official release packaging and signing are separate processes; see [packaging/README.md](packaging/README.md) and the [release runbook](docs/release-runbook.md).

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

## Frequently asked questions

<details>
<summary><strong>Is Al-Khandaq a full antivirus or EDR?</strong></summary>

No. It checks security posture and scans for known indicators, but it does not provide complete attack detection or prevention. On Windows, Microsoft Defender provides file blocking; Al-Khandaq’s file scanning does not replace it. See the [user guide](docs/user-guide.md) for platform-specific limitations.

</details>

<details>
<summary><strong>Does Al-Khandaq upload my computer’s data?</strong></summary>

It sends no telemetry or crash reports. Some optional lookups can send computer-related data when enabled. See the [complete connection reference](docs/privacy-connections.md).

</details>

<details>
<summary><strong>Will it change settings automatically?</strong></summary>

No. Supported fixes are planned first and require administrator approval before they are applied. The agent does not silently remediate findings.

</details>

<details>
<summary><strong>Can I manage endpoints with the fleet console?</strong></summary>

The fleet console is a preview, and the endpoint agent does not currently report to it. Do not rely on it for fleet monitoring.

</details>

## Documentation and project links

- **Using Al-Khandaq:** [User guide](docs/user-guide.md) · [Administrator guide](docs/admin-guide.md) · [Feature overview](docs/features.md)
- **Privacy and operations:** [Privacy and network connections](docs/privacy-connections.md) · [Accessibility](docs/accessibility.md) · [SIEM integration](docs/siem.md)
- **Project:** [Changelog](CHANGELOG.md) · [Governance](GOVERNANCE.md) · [Licensing](LICENSING.md) · [Trademarks](TRADEMARKS.md)
- **Get help:** [Open a project issue](https://github.com/AkhundBaba/khandaq/issues) · [Contact the team](mailto:info@akhundbaba.af)
- **Report a vulnerability:** follow the private reporting instructions in [SECURITY.md](SECURITY.md); do not post security reports in public issues.

## Contributing

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) and [GOVERNANCE.md](GOVERNANCE.md) before opening a pull request. The project uses the Developer Certificate of Origin; new commits require your sign-off (`git commit -s`). Do not sign off on behalf of another contributor.

## License

Most first-party source is licensed under **GPL-3.0-only**. The first-party fleet server and its frontend are licensed under **AGPL-3.0-only**. Third-party components, data, and downloaded rules may have separate terms. See [LICENSING.md](LICENSING.md) and the applicable license and release notices for details. The Al-Khandaq name and marks are addressed separately in [TRADEMARKS.md](TRADEMARKS.md).
