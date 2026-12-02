# Al-Khandaq 1.0.0, release candidate 1

Release candidate, 2026-11-03. Tagged `v1.0.0-rc.1`. The package version is 1.0.0. MSI and Debian versions can't carry an "rc" suffix, so an RC is identified by its tag and its checksums.

> **Updated 2026-11-13.** This page is the record of rc.1 as released. Several things below have changed since; the full list is in [CHANGELOG.md](../CHANGELOG.md). In short:
>
> - **Checks:** 173 across all platforms (132 run on Windows), up from 123.
> - **Licence:** personal use is now free **including every fix**; keys unlock organisation features only (decision D1, [licensing.md](licensing.md)). The "valid licence" and "fixes are refused" lines below no longer apply.
> - **Updates:** Al-Khandaq now updates itself from a signed channel ([admin guide §7.3](admin-guide.md#73-self-update)).
> - **Privacy:** every connection is listed in [privacy-connections.md](privacy-connections.md); OSV.dev on Ubuntu is now opt-in.
> - **Malware scanning** is described as a second opinion beside the computer's own antivirus. **macOS** is experimental.
> - Pashto and Dari now cover findings too, still machine-translated.

This candidate is for a **pilot on clean installs**. It is not yet a general release; see [Before 1.0.0 final](#before-100-final).

## What Al-Khandaq is

An endpoint security posture checker with malware scanning, for Windows and Ubuntu. A service runs read-only checks on a schedule and scores the computer. An administrator can approve fixes. Every fix runs through one plan, approve, apply path and is recorded in an audit log. It is not an EDR: it doesn't stop attacks as they happen.

| Platform | Packages |
|---|---|
| Windows 10/11, Windows Server 2019 and later (x64) | `AlKhandaq-1.0.0-x64.msi` |
| Ubuntu 22.04, 24.04, 26.04 (amd64) | `khandaq_1.0.0-1_amd64.deb` (agent, CLI, tray), `khandaq-desktop_1.0.0-1_amd64.deb` (app) |
| Fedora / RHEL (x86_64), unsupported extra | `khandaq-1.0.0-1.x86_64.rpm`, `khandaq-desktop-1.0.0-1.x86_64.rpm` |

Verify every file against `SHA256SUMS-windows.txt` / `SHA256SUMS-linux.txt`. CycloneDX SBOMs ship alongside.

## In this release

- **123 checks** (at rc.1) across hardware and boot, the operating system, software, network, and malware scanning. Each check reports Error or "needs admin" when it can't tell, never a guess.
- **Framework mapping.** Every check maps to the ASD Essential Eight (strategy and maturity level), Microsoft security baselines or the CIS Ubuntu benchmark, and MITRE ATT&CK v20. Run `khandaq list --frameworks` to see it. Coverage per strategy is shown honestly; no overall maturity level is claimed. See [frameworks.md](frameworks.md).
- **Honest scoring.** The verdicts are Safe, At risk, Critical and Incomplete. Incomplete means important checks couldn't run. Accepted risks are shown in the verdict and lapse on their review date.
- **Fixes.** 20 actions. Every apply needs administrator approval and, in rc.1, a valid licence (no longer since D1). Changes are recorded and, where possible, undoable.
- **Expert screen.** A "fix first" list ranked by severity, known exploitation, network exposure and the machine's role. An Essential Eight coverage view. Hardening profiles (Basic, Recommended, Strict; 29 settings) applied as one plan with whole-run undo. Drift alerts when something that passed starts failing.
- **"I think I've been hacked".** A guided triage page with first steps.
- **Malware scanning.** YARA rules, quick, full and path scans, Defender scans on Windows, quarantine and restore. Scans, rule updates and restore work without a licence.
- **Licensing.** Offline Ed25519-signed keys with no phone-home. In rc.1, without a licence the product still scanned and reported but refused fixes; since D1 fixes are free and keys unlock organisation features only. Reinstalling does not restart a licence. See [licensing.md](licensing.md).
- **Languages.** English, Pashto and Dari, right-to-left where needed.
- **Guides.** [User guide](user-guide.md), [admin guide](admin-guide.md), [features and checks reference](features.md).

## Security work before this candidate

An independent trust review found 10 P0 issues. All are fixed and re-reviewed. Among them: local privilege escalation through uninstall and restore flows, a world-readable data folder, a score that could say Safe when it didn't know, and a systemd unit that blinded the Linux scanner. The pilot gate on 2026-11-01 closed the last blocker (data-folder adoption) and approved a pilot on clean installs. See [the security policy](../SECURITY.md) for reporting new issues.

## Verification of this candidate

| Gate | Result |
|---|---|
| Windows tests (`cargo test --workspace`) | 796 passed, 0 failed |
| Ubuntu tests (WSL 24.04, app excluded: needs WebKitGTK at test time) | 735 passed, 0 failed |
| Release CLI smoke scan, unelevated | Windows 11: 96 checks, 31/100 At risk, exit code 1. Ubuntu (WSL): 57 checks, 57/100 At risk |
| `cargo clippy --workspace --all-targets` | clean on Windows and Ubuntu |
| `cargo deny check` | advisories, bans, licences, sources ok |
| `cargo audit` | no unaccepted vulnerabilities. Accepted: `rsa` timing (RUSTSEC-2023-0071), which never applies because Al-Khandaq doesn't decrypt with a private key. Unmaintained transitive crates are reported, not gating. |
| MSI ICE validation | clean. `AlKhandaq-1.0.0-x64.msi` SHA-256 `5fe82a40c02acbb9f87d41ecabf5cec22c4230c5368f310cbac9b1655f257fdf`, unsigned |
| Linux packages, lintian | no errors; warnings reviewed (for example, `agent.toml` is 0600 on purpose because it holds secrets) |
| Release builds trust only the release licence key | the `dev-key` feature is not enabled in any normal build |

## Known limitations

See [admin guide §20](admin-guide.md#20-known-limitations). In short: hidden accounts aren't reported; an Error on the pending-updates check can still give Safe; a process holding the data folder blocks install (it fails safe); upgrades from pre-release builds lose data, so use clean installs; there's no self-update (added since); Pashto and Dari text is machine-translated; the installers are unsigned.

## Before 1.0.0 final

These need a person, a machine or a certificate that this build environment doesn't have.

| # | Item | Who | Done when |
|---|---|---|---|
| 1 | **Elevated and service run.** Install the MSI on a test Windows 11 machine. Run `cargo test -- --ignored` elevated for the 5 `paths.rs` tests. Confirm the service starts as SYSTEM, the UAC approval works, and a scan as SYSTEM completes. | You | All pass; note results in HANDOVER |
| 2 | **Real systemd run.** Install the `.deb` on a clean Ubuntu 24.04 VM (not WSL). Confirm the service starts under the shipped unit, real-time scanning sees file writes, the polkit approval works, and `apt remove`/`purge` behave as documented. | You | As above |
| 3 | **Inno fallback installer.** Compile `packaging/windows/AlKhandaq.iss` with Inno Setup 6. It changed since its last build and can't be compiled here. Run it twice with `/FLEET_URL=` and confirm `agent.toml` has one `[fleet]` section. | You | Builds and behaves |
| 4 | **Native translation review.** A Pashto speaker and a Dari speaker read every screen in the running app (`khandaq-app --demo`, Settings > Language). See `crates/khandaq-app/ui/i18n/REVIEW.md`. | Native speakers | REVIEW.md signed off |
| 5 | **Code signing.** Get an Authenticode certificate and sign the MSI and binaries (`packaging/windows/sign.ps1`). Until then, SmartScreen warns on install. | You | Signed MSI verifies |
| 6 | **Licence signing key offline.** Move `khandaq-licence-signing.key` off the online PC, as planned. | You | Key not on any networked machine |
| 7 | **Pilot.** Run on a few clean-installed machines for at least a week. Watch for false Fails, noisy drift and scan time. | You and pilot users | No new High issue |
| 8 | **Upgrade test.** Install `rc.1`, then the final build over it, and confirm data and settings survive. Upgrades only break for pre-1.0 builds. | You | Data kept |
