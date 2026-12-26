<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/presentation/readme/hero-dark.svg">
  <img src="docs/presentation/readme/hero-light.svg" alt="Al-Khandaq" width="440">
</picture>

<h3>Security posture checks for your computer, run locally, explained in plain language.</h3>

Al-Khandaq (الخندق, “the trench”) checks hardware, operating system, software and network settings,<br>
tells you what needs attention, and only changes something after an administrator approves it.

[![CI](https://img.shields.io/github/actions/workflow/status/AkhundBaba/khandaq/ci.yml?branch=main&style=flat-square&label=CI)](https://github.com/AkhundBaba/khandaq/actions/workflows/ci.yml)
[![Latest release](https://img.shields.io/github/v/release/AkhundBaba/khandaq?style=flat-square&label=release)](https://github.com/AkhundBaba/khandaq/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/AkhundBaba/khandaq/total?style=flat-square&label=downloads)](https://github.com/AkhundBaba/khandaq/releases)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/AkhundBaba/khandaq/badge?style=flat-square)](https://scorecard.dev/viewer/?uri=github.com/AkhundBaba/khandaq)
[![Endpoint licence: GPL-3.0-only](https://img.shields.io/badge/endpoint-GPL--3.0--only-blue?style=flat-square)](LICENSING.md)
[![Fleet licence: AGPL-3.0-only](https://img.shields.io/badge/fleet-AGPL--3.0--only-blueviolet?style=flat-square)](LICENSING.md)

**[Website](https://www.al-khandaq.com/)** · **[Download](https://www.al-khandaq.com/download/)** · **[User guide](docs/user-guide.md)** · **[Administrator guide](docs/admin-guide.md)** · **[Security](SECURITY.md)**

<br>

**222 checks** · **Windows, macOS, Linux** · **English, Dari, Pashto** · **0 telemetry** · **1,900+ tests, 11 fuzz targets** · **signed releases with SBOMs**

<br>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/presentation/readme/tour-dark.webp">
  <img src="docs/presentation/readme/tour-light.webp" alt="An animated tour of the app with demonstration data: Home with the computer drawn as four lines, the Problems list, Protection, Expert view's Fix first list, the incident first-steps page, the 90-day History chart and Updates." width="920">
</picture>

<sub><em>Demonstration data only: these screens come from the app’s built-in demo, not from a live system or a real scan.</em></sub>

</div>

## Why Al-Khandaq

Most people cannot tell whether their computer is set up safely, and most security tools either say too little (“protected”) or too much (a wall of jargon). Al-Khandaq sits in between: it runs read-only checks on the machine itself, gives a score and a verdict, says in plain language why each finding matters, and offers a fix you can inspect before anything changes.

| | |
|---|---|
| **Four layers** | Hardware and firmware, operating system, installed software and network: more than 220 checks across Windows, Ubuntu and macOS ([full list](docs/features.md)). |
| **Plain language** | Each finding says what was seen, why it matters and what to do, in English, Dari (fa-AF) and Pashto, with right-to-left layouts. |
| **You stay in charge** | Fixes are planned first, need administrator approval, are audited, and can be undone where the platform allows. Nothing is changed silently. |
| **Private by default** | No telemetry and no crash reports. Every network connection is [documented](docs/privacy-connections.md), and optional lookups can be turned off. |
| **Honest results** | Checks that could not run are shown as such, not counted as passed. A good score is not proof that a computer was never compromised. |

### How it compares

| | Al-Khandaq | [Lynis](https://github.com/CISOfy/lynis) | [osquery](https://github.com/osquery/osquery) | Windows Security |
|---|---|---|---|---|
| Platforms | Windows, macOS, Linux | Linux, macOS, Unix | Windows, macOS, Linux | Windows |
| Made for | Anyone, plus administrators | Auditors and administrators | Security teams writing SQL | Anyone |
| Result | Score, verdict and plain-language findings | Hardening index and suggestions | Raw query results | Status per protection area |
| Fixes | Planned, approved, audited, undoable | Advice only | None | Some one-click fixes |
| Desktop app | Yes | No (command line) | No (command line) | Yes |
| Languages | English, Dari, Pashto | Several (not Dari or Pashto) | English | Many |
| Open source | Yes (GPL-3.0) | Yes (GPL-3.0) | Yes (Apache-2.0 / GPL-2.0) | No |

They work well together: on Windows, Al-Khandaq checks that Microsoft Defender is on and current rather than replacing it.

> [!NOTE]
> Al-Khandaq is not a full antivirus or endpoint detection and response (EDR) product. Read the [scope and limitations](docs/user-guide.md#1-what-al-khandaq-does-and-doesnt-do) before relying on its findings.

## Features

<table>
  <tr>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/presentation/readme/findings-dark.webp">
        <img src="docs/presentation/readme/findings-light.webp" alt="The Problems screen: a line climbing from the score of 71 past the safe mark at 80, then an end-of-life Office release with why it matters and how to fix it" width="100%">
      </picture>
      <h4>Findings you can act on</h4>
      Problems shows the climb to a safe score and how many points each fix gives. Each problem has a severity, the evidence behind it and the steps to fix it. Accept a risk you cannot fix yet, with a name and a date to look again.
    </td>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/presentation/readme/protection-dark.webp">
        <img src="docs/presentation/readme/protection-light.webp" alt="The Protection screen: Microsoft Defender's status and today's scans and detections on one time line" width="100%">
      </picture>
      <h4>Malware scanning, as a second opinion</h4>
      YARA-X rules, scans on demand, monitored folders and quarantine. On Windows it checks that Microsoft Defender is on and current; it does not replace it.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/presentation/readme/expert-fix-first-dark.webp">
        <img src="docs/presentation/readme/expert-fix-first-light.webp" alt="Expert view: the Fix first list ranks problems by how bad and how reachable they are" width="100%">
      </picture>
      <h4>Expert view</h4>
      Fix first ranking, Essential Eight and framework mappings, hardening profiles you can undo, and incident first steps for “I think I’ve been hacked”.
    </td>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/presentation/readme/history-dark.webp">
        <img src="docs/presentation/readme/history-light.webp" alt="The History screen: the score over the last 90 days and per-layer trends" width="100%">
      </picture>
      <h4>History and audit trail</h4>
      The score over time, every change Al-Khandaq made, every decision a person recorded, and reports you can export.
    </td>
  </tr>
</table>

<details>
<summary><strong>More: updates, devices, remote access, administration</strong></summary>

- **Updates:** Windows Update or apt for the system, winget, snap or Flatpak for apps, and per-user apps; every install waits for approval.
- **Devices and privacy:** which app uses the camera or microphone, and new USB devices, including keyboards that may be fake (“BadUSB”).
- **Remote access:** finds remote-control (RMM) tools from a catalogue, a common tool of scammers.
- **Administration:** Group Policy (ADMX) templates, managed settings, SIEM output and a local agent API. See the [administrator guide](docs/admin-guide.md), [policy reference](docs/policy.md) and [SIEM integration](docs/siem.md).
- **Command line:** the `khandaq` command runs scans and prints text or JSON.
- **Fleet console (preview):** an early server and web console. The endpoint agent does **not** report to it yet.

</details>

## Install

Download from the [official download page](https://www.al-khandaq.com/download/) or the [latest GitHub release](https://github.com/AkhundBaba/khandaq/releases/latest), and check the file against the published `SHA256SUMS-*.txt` (each has a `.sig` signature).

> [!IMPORTANT]
> Al-Khandaq runs a privileged background service. Install it only from official project links.

<details open>
<summary><strong>Windows</strong> · 10 and 11, Server 2019 or later (x64)</summary>

Run `AlKhandaq-<version>-x64.msi` and approve the administrator prompt. The installer adds the service, the tray, a Start menu shortcut and the `khandaq` command.

The Windows installer for 1.0 is **not code-signed yet**, so SmartScreen may show “Unknown publisher”. Continue only if the checksum matches. Windows Server also needs the Microsoft Edge WebView2 Runtime for the app. Details: [user guide, Windows](docs/user-guide.md#3-install-on-windows).

</details>

<details>
<summary><strong>macOS</strong> · 11 Big Sur or later (Apple silicon and Intel)</summary>

Open `Al-Khandaq-<version>.pkg` (signed with an Apple Developer ID and notarised). Then give `khandaq-agent` **Full Disk Access** in System Settings for complete malware scans. Managed Macs can use `Al-Khandaq-Agent-<version>.pkg`, which has no app.

Details: [user guide, macOS](docs/user-guide.md#2-install-on-macos) · [macOS notes](docs/macos.md) · [parity with Windows](docs/macos-parity.md).

</details>

<details>
<summary><strong>Ubuntu</strong> · 22.04, 24.04 and 26.04 (amd64)</summary>

In the folder with the downloaded files:

```sh
sudo ./install.sh            # desktop: agent, khandaq command and app
sudo ./install.sh --server   # server: no app
```

`install.sh` checks the packages against `SHA256SUMS-linux.txt` before installing. Log out and back in afterwards so the new `khandaq` groups apply. Other distributions are not tested. Details: [user guide, Ubuntu](docs/user-guide.md#4-install-on-ubuntu).

</details>

## Build from source

Install [Rust](https://www.rust-lang.org/tools/install); the toolchain is pinned in [`rust-toolchain.toml`](rust-toolchain.toml). Then, from the repository root:

```sh
cargo run -p khandaq-cli -- scan            # scan this computer
cargo run -p khandaq-cli -- scan --domain os --json
```

Run from an elevated terminal for checks that need administrator rights; the others report that they could not run.

<details>
<summary><strong>Platform prerequisites, tests and the demo app</strong></summary>

- **Windows:** MSVC C++ Build Tools and the Windows SDK.
- **Ubuntu:** for the desktop app, `libwebkit2gtk-4.1-dev`, `libsoup-3.0-dev`, `libjavascriptcoregtk-4.1-dev`, `libayatana-appindicator3-dev`, `librsvg2-dev` and `pkg-config`.
- **macOS:** Xcode Command Line Tools.

```sh
cargo build --workspace --all-targets --locked
cargo test --workspace --locked --no-fail-fast
cargo run -p khandaq-app -- --demo            # the desktop app with demonstration data
```

Ordinary builds and tests need no signing keys or licensed fonts; tests that need keys make temporary ones. Release packaging and signing are separate: see [packaging/README.md](packaging/README.md) and the [release runbook](docs/release-runbook.md). The README images are rebuilt with [`docs/presentation/readme/build.py`](docs/presentation/readme/build.py).

</details>

## How it works

```mermaid
flowchart LR
    subgraph user["Your session"]
        app["Desktop app"]
        tray["Tray and notifications"]
        cli["khandaq CLI"]
    end
    subgraph svc["Background service (privileged)"]
        agent["khandaq-agent<br>scheduler, history, audit log"]
        checks["Checks<br>hardware · OS · software · network"]
        av["Malware scanning<br>YARA-X, quarantine"]
        actions["Approved actions<br>plan → approve → apply → undo"]
    end
    app & tray & cli <-->|"local IPC"| agent
    agent --> checks
    agent --> av
    agent --> actions
```

The **agent** runs the read-only checks on a schedule, keeps the history and the audit log, and is the only part that can change the system. The **app**, **tray** and **CLI** talk to it over a local connection; changing anything requires a plan that an administrator has approved.

<details>
<summary><strong>Repository layout</strong></summary>

| Component | Purpose |
|---|---|
| [`khandaq-core`](crates/khandaq-core/) | Finding model, check runner, scoring, verdicts and action interfaces |
| [`khandaq-hardware`](crates/khandaq-hardware/), [`khandaq-os`](crates/khandaq-os/), [`khandaq-software`](crates/khandaq-software/), [`khandaq-network`](crates/khandaq-network/) | The checks for each layer |
| [`khandaq-av`](crates/khandaq-av/) | Malware scanning, rules and quarantine |
| [`khandaq-agent`](crates/khandaq-agent/) | Background service, scheduled checks, history, local IPC and approved actions |
| [`khandaq-app`](crates/khandaq-app/) and [`khandaq-tray`](crates/khandaq-tray/) | Desktop app (Tauri), notifications and system tray |
| [`khandaq-cli`](crates/khandaq-cli/) | The `khandaq` command-line tool |
| [`khandaq-fleet`](crates/khandaq-fleet/) | Preview fleet server and web console |

</details>

## Documentation

| Using it | Running it | The project |
|---|---|---|
| [User guide](docs/user-guide.md) | [Administrator guide](docs/admin-guide.md) | [Changelog](CHANGELOG.md) |
| [Features and checks](docs/features.md) | [Privacy and connections](docs/privacy-connections.md) | [Governance](GOVERNANCE.md) |
| [Expert view](docs/expert-layer.md) | [Policy reference](docs/policy.md) | [Licensing](LICENSING.md) |
| [Accessibility](docs/accessibility.md) | [SIEM integration](docs/siem.md) | [Trademarks](TRADEMARKS.md) |

<details>
<summary><strong>Frequently asked questions</strong></summary>

**Is Al-Khandaq a full antivirus or EDR?**
No. It checks security posture and scans for known indicators, but it does not provide complete attack detection or prevention. On Windows, Microsoft Defender blocks files; Al-Khandaq’s scanning does not replace it.

**Does it upload my computer’s data?**
It sends no telemetry or crash reports. Some optional lookups send computer-related data when turned on; the [connection reference](docs/privacy-connections.md) lists each destination and how to turn it off.

**Will it change settings automatically?**
No. Fixes are planned first and need administrator approval before they are applied.

**Can I manage many computers with the fleet console?**
Not yet. The fleet console is a preview and the endpoint agent does not report to it. Do not rely on it for monitoring.

</details>

## Contributing

Contributions are welcome: bug reports, translations, documentation, tests, checks and detection rules. Start with [CONTRIBUTING.md](CONTRIBUTING.md), follow the [Code of Conduct](CODE_OF_CONDUCT.md), and see [AGENTS.md](AGENTS.md) if you work with a coding assistant. Discuss larger features in an [issue](https://github.com/AkhundBaba/khandaq/issues) first.

Every commit needs a [Developer Certificate of Origin](DCO) sign-off: `git commit -s`.

## Security

Please report vulnerabilities **privately**, as described in [SECURITY.md](SECURITY.md). Do not open a public issue for a security report.

## Licence

The endpoint software is **GPL-3.0-only**; the fleet server and its web console are **AGPL-3.0-only**. Third-party components, data and downloaded rules keep their own terms. See [LICENSING.md](LICENSING.md); the Al-Khandaq name and marks are covered in [TRADEMARKS.md](TRADEMARKS.md).

## Acknowledgements

Al-Khandaq is built with [Rust](https://www.rust-lang.org/), [Tauri](https://tauri.app/) and [YARA-X](https://virustotal.github.io/yara-x/), among the open-source projects listed in each release’s `THIRD-PARTY-NOTICES.txt`. Thanks to everyone who reports issues, translates and reviews.

<div align="center">
<br>
<sub>Made in Kabul by <strong>Akhund Baba Software Development Services</strong> · <a href="https://www.al-khandaq.com/">al-khandaq.com</a> · <a href="mailto:info@akhundbaba.af">info@akhundbaba.af</a></sub>
</div>
