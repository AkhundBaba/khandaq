# Packaging

One file installs Al-Khandaq and leaves the agent running.

| Platform | Artifact | Built by | Details |
|---|---|---|---|
| Windows 10/11, Server 2019+ (x64) | `AlKhandaq-<ver>-x64.msi` (WiX v5) or `AlKhandaq-<ver>-x64-setup.exe` (Inno Setup fallback) | `build-windows.ps1` | [windows/README.md](windows/README.md) |
| Ubuntu 22.04 / 24.04 / 26.04 (amd64) | `khandaq_<ver>-1_amd64.deb` (agent, CLI, tray) and `khandaq-desktop_<ver>-1_amd64.deb` (app) | `build-linux.sh` | [linux/README.md](linux/README.md) |
| Fedora / RHEL (x86_64), bonus | `khandaq-<ver>-1.x86_64.rpm`, `khandaq-desktop-...rpm` | `build-linux.sh` | [linux/README.md](linux/README.md) |
| macOS 11+ (Apple Silicon and Intel), **experimental**: not in release artefacts until owner decision D5 (release builds refuse without `KHANDAQ_MACOS_D5=approved`) | `Al-Khandaq-<ver>.pkg` (app, agent, CLI, login item; its welcome page says experimental) and `Al-Khandaq.app` | `build-macos.sh` | [../docs/macos.md](../docs/macos.md), [../docs/macos-parity.md](../docs/macos-parity.md) |

Public releases require production trust keys and platform signing.
The internal Mac full and agent-only installers have passed Developer ID
signing, Apple notarization, stapling and Gatekeeper verification. Their
current public coverage and limitations are summarised in
[the Mac coverage document](../docs/macos-parity.md).
Windows signing credentials and current Windows/Linux release candidates
still need validation on those platforms.

> **Licence key.** Release builds accept only licences signed with a key listed
> in `crates/khandaq-licence/keys/release.pub`, and both build scripts stop
> while it lists none. Make the key offline first: [docs/licensing.md](../docs/licensing.md).
> The issuing tool (`khandaq-licence`) is never packaged.

The Windows and Linux builders write CycloneDX SBOMs (`*.cdx.json`). Each
platform writes its `SHA256SUMS-*.txt` files into `dist/`. Signed self-update
verification and installer handoff are implemented. Production keys and
signed Mac version-to-version update and rollback validation remain part of
release preparation. See [UPDATES.md](UPDATES.md) and
[the release runbook](../docs/release-runbook.md).

```
packaging/
  build-windows.ps1        release build, signing, MSI (or setup.exe), SBOM, SHA256SUMS
  build-linux.sh           release build, .deb x2, .rpm x2, SBOM, SHA256SUMS (run in WSL/Ubuntu)
  build-macos.sh           app and PKG, Developer ID/notarization, offline signing kits
  macos/org.alkhandaq.app.plist   LaunchAgent: the app in every user's menu bar at login
  macos/scripts/           .pkg preinstall/postinstall (stop agent; config, daemon, groups, start app)
  macos/uninstall.sh       removes everything but data, logs, config and groups (sudo)
  sbom.py                  merges cargo-cyclonedx output into one SBOM per package
  common/agent.toml        default config (commented), shared by both platforms
  common/LICENSE.txt       licence shown by the installers (copy of the root GPLv3 LICENSE)
  windows/Product.wxs      MSI: files, service, Run key, PATH, data folder, fleet properties
  windows/UI.wxs           MSI UI: licence, finish checkbox, keep-or-delete-data page
  windows/AlKhandaq.iss    Inno Setup fallback with the same behaviour
  windows/sign.ps1         signtool wrapper (cert from environment; skips with a warning)
  linux/deb/khandaq/       maintainer scripts (postinst, prerm, postrm)
  linux/rpm/               RPM scriptlets
  linux/install.sh         installs the .debs next to it (checksums verified, apt resolves deps)
  linux/*.desktop          app launcher and tray XDG autostart
```

## Building

Windows (PowerShell, from the repo root):

```
powershell -ExecutionPolicy Bypass -File packaging\build-windows.ps1
```

Tools: the Rust MSVC toolchain; WiX v5
(`winget install Microsoft.DotNet.SDK.8`, then
`dotnet tool install --global wix --version 5.0.2` and
`wix extension add -g WixToolset.Util.wixext/5.0.2 WixToolset.UI.wixext/5.0.2`)
or Inno Setup 6 (`winget install JRSoftware.InnoSetup`, used automatically
when WiX is missing, or with `-Inno`); `cargo install cargo-cyclonedx --locked`
and Python 3 for the SBOM; the Windows SDK's signtool for signing.

Linux (Ubuntu, or WSL from a Windows checkout):

```
packaging/build-linux.sh
# From Windows: wsl -d Ubuntu -- env SOURCE_DATE_EPOCH=<git log -1 --format=%ct> bash packaging/build-linux.sh
```

Tools: rustup, `gcc`, `pkg-config`, `dpkg-dev`; for `khandaq-desktop`
`sudo apt install libwebkit2gtk-4.1-dev libayatana-appindicator3-dev librsvg2-dev`
(without them only `khandaq` is built); optionally `sudo apt install lintian`
and `cargo install --locked cargo-generate-rpm cargo-cyclonedx`.

WiX, cargo-deb/cargo-generate-rpm, cargo-cyclonedx and Inno Setup are build
tools only; nothing from them ships in the packages except Windows
Installer's standard custom-action DLLs from WixToolset.Util (MS-RL), which
WiX embeds in every MSI that uses its util extension.

## SBOM

`sbom.py` runs `cargo cyclonedx` (CycloneDX 1.5, JSON, no build-only
dependencies) for the package's target triple and merges the SBOMs of the
crates that ship (agent, CLI, tray, app) under one `Al-Khandaq` application
component. Local paths in `bom-ref`s are rewritten to `file:///build/...` so
the SBOM does not depend on the build machine. Publish it next to the
installer; `cargo deny check licenses` (repo `deny.toml`) remains the
licence gate.

## Reproducibility

The aim is that the same commit, toolchain and tool versions give
bit-identical binaries and `.deb`/`.rpm` files, and an MSI that differs only
in the fields Windows Installer requires to be unique.

What the scripts do:

- `--locked` builds against the committed `Cargo.lock`. Use the same Rust
  toolchain (1.99) on every builder; the repo has no `rust-toolchain.toml`
  yet, and adding one would pin it.
- `SOURCE_DATE_EPOCH` is the last commit's time. It fixes file mtimes in the
  `.deb` (`touch`, then `dpkg-deb`, which also uses it for the `ar` headers),
  the `.rpm` (`--source-date`), the Debian changelog date and the SBOM
  timestamp. Under WSL, `.git` of a worktree may point at a Windows path,
  so pass the value in from Windows (see above).
- `--remap-path-prefix` replaces the checkout path with `/build` and
  `CARGO_HOME` with `/cargo` in panic messages and debug info, so binaries do
  not contain the builder's user name or folder layout.
- Release profile: `codegen-units = 1`, thin LTO, symbols stripped.
- `.deb` contents are added in sorted order with `--root-owner-group`, `xz`
  compression and fixed permissions (`umask 022`, explicit modes).
- Windows binaries are built with a static CRT (`+crt-static`), which also
  removes the VC++ redistributable from the install requirements.

Known sources of difference:

- **Linux glibc floor.** `build-linux.sh` sets `libc6 (>= ...)` from the
  newest glibc symbol the binaries need, skipping weak references (Rust's
  std links `pidfd_spawnp` and friends weakly and falls back at run time).
  Built on Ubuntu 24.04 that is currently `libc6 (>= 2.34)`, so the packages
  install on 22.04, 24.04 and 26.04. A different build host can change the
  binaries; build releases on one fixed image.
- **MSI.** Each build gets a new `ProductCode` and `PackageCode` (Windows
  Installer requires a new package code for every distinct package) and the
  summary information stream records the build time. Compare MSIs by
  extracting them (`msiexec /a`) and diffing the files.
- **Authenticode and RPM signatures** contain the signing time from the
  timestamp server; verify reproducibility before signing or strip the
  signature first (`signtool remove /s`, for test comparisons only).
- **Tauri app.** `tauri-build` embeds the frontend assets; it regenerates
  `crates/khandaq-app/gen/schemas/*.json` during the build (the scripts do not
  commit them).

To check: build twice from clean checkouts in different folders and compare
`sha256sum` of the binaries and `.deb`s (or use `diffoscope`).
