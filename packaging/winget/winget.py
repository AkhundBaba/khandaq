#!/usr/bin/env python3
"""Writes the winget manifests (multi-file, schema 1.9.0) for one release.

    python3 packaging/winget/winget.py --version 1.1.0 --msi dist/AlKhandaq-1.1.0-x64.msi \\
        [--product-code {GUID}] [--url-base https://downloads.al-khandaq.com/releases] \\
        [--release-notes-url ...] --out dist/winget

Output: `<out>/manifests/a/AkhundBaba/AlKhandaq/<version>/` with the version,
installer and en-US locale files, laid out as in microsoft/winget-pkgs, and
`<out>/PULL_REQUEST.md`, the PR description (from PULL_REQUEST_TEMPLATE.md).

Run it on the **signed** MSI: the installer hash winget checks is the hash of
the file users download. `--product-code` is the MSI's ProductCode (WiX
generates one per build); build-signed-release.ps1 reads it from the MSI.
Submit with `wingetcreate submit <out>/manifests/a/AkhundBaba/AlKhandaq/<version>`
or a manual PR to microsoft/winget-pkgs (docs/release-runbook.md, "winget").
"""
import argparse
import hashlib
import pathlib
import re
import sys

PACKAGE_ID = "AkhundBaba.AlKhandaq"
SCHEMA = "1.9.0"
UPGRADE_CODE = "{B6535E8F-15E8-437E-9663-9361F2004ECE}"
HERE = pathlib.Path(__file__).resolve().parent


def header(kind):
    return (
        "# Created with packaging/winget/winget.py\n"
        f"# yaml-language-server: $schema=https://aka.ms/winget-manifest.{kind}.{SCHEMA}.schema.json\n\n"
    )


def q(s):
    """A YAML double-quoted scalar."""
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def manifests(version, sha, url, product_code=None, notes_url=None, date=None):
    installer = [
        header("installer"),
        f"PackageIdentifier: {PACKAGE_ID}\n",
        f"PackageVersion: {version}\n",
        "MinimumOSVersion: 10.0.17763.0\n",
        "InstallerType: wix\n",
        "Scope: machine\n",
        "InstallModes:\n  - interactive\n  - silent\n  - silentWithProgress\n",
        "UpgradeBehavior: install\n",
        "ElevationRequirement: elevatesSelf\n",
    ]
    if date:
        installer.append(f"ReleaseDate: {date}\n")
    installer += [
        "Installers:\n",
        "  - Architecture: x64\n",
        f"    InstallerUrl: {url}\n",
        f"    InstallerSha256: {sha.upper()}\n",
    ]
    if product_code:
        installer.append(f"    ProductCode: {q(product_code)}\n")
        installer.append("    AppsAndFeaturesEntries:\n")
        installer.append(f"      - UpgradeCode: {q(UPGRADE_CODE)}\n")
    installer.append(f"ManifestType: installer\nManifestVersion: {SCHEMA}\n")

    locale = [
        header("defaultLocale"),
        f"PackageIdentifier: {PACKAGE_ID}\n",
        f"PackageVersion: {version}\n",
        "PackageLocale: en-US\n",
        "Publisher: Akhund Baba\n",
        "PublisherUrl: https://akhundbaba.af\n",
        "PublisherSupportUrl: https://www.al-khandaq.com/docs/\n",
        "PrivacyUrl: https://www.al-khandaq.com/privacy/\n",
        "PackageName: Al-Khandaq\n",
        "PackageUrl: https://www.al-khandaq.com\n",
        "License: GPL-3.0-only\n",
        "LicenseUrl: https://www.al-khandaq.com/legal/eula/\n",
        "Copyright: Copyright (c) 2026 Akhund Baba\n",
        "ShortDescription: Checks and hardens the security settings of your computer, in English, Pashto and Dari.\n",
        "Description: |-\n"
        "  Al-Khandaq checks a Windows computer against security baselines, explains each problem in plain\n"
        "  language and fixes it with one click when you agree. It updates programs, watches for malware\n"
        "  as a second opinion beside your antivirus, and works offline. Free for home use.\n",
        "Moniker: al-khandaq\n",
        "Tags:\n  - security\n  - hardening\n  - baseline\n  - privacy\n  - pashto\n  - dari\n",
    ]
    if notes_url:
        locale.append(f"ReleaseNotesUrl: {notes_url}\n")
    locale.append(f"ManifestType: defaultLocale\nManifestVersion: {SCHEMA}\n")

    ver = [
        header("version"),
        f"PackageIdentifier: {PACKAGE_ID}\n",
        f"PackageVersion: {version}\n",
        "DefaultLocale: en-US\n",
        f"ManifestType: version\nManifestVersion: {SCHEMA}\n",
    ]
    return {
        f"{PACKAGE_ID}.installer.yaml": "".join(installer),
        f"{PACKAGE_ID}.locale.en-US.yaml": "".join(locale),
        f"{PACKAGE_ID}.yaml": "".join(ver),
    }


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--version", required=True)
    ap.add_argument("--msi", required=True, help="the signed MSI users download")
    ap.add_argument("--url-base", default="https://downloads.al-khandaq.com/releases")
    ap.add_argument("--product-code")
    ap.add_argument("--release-notes-url")
    ap.add_argument("--date", help="YYYY-MM-DD")
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    if not re.fullmatch(r"\d+\.\d+\.\d+(-[0-9A-Za-z.]+)?", a.version):
        ap.error("--version is semver")
    if a.product_code and not re.fullmatch(r"\{[0-9A-Fa-f-]{36}\}", a.product_code):
        ap.error("--product-code is a {GUID}")
    msi = pathlib.Path(a.msi)
    sha = hashlib.sha256(msi.read_bytes()).hexdigest()
    url = f"{a.url_base.rstrip('/')}/{a.version}/{msi.name}"
    files = manifests(a.version, sha, url, a.product_code, a.release_notes_url, a.date)
    folder = pathlib.Path(a.out) / "manifests" / "a" / "AkhundBaba" / "AlKhandaq" / a.version
    folder.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        with (folder / name).open("w", encoding="utf-8", newline="\n") as manifest:
            manifest.write(text)
    template = (HERE / "PULL_REQUEST_TEMPLATE.md").read_text(encoding="utf-8")
    pr = template.replace("{version}", a.version).replace("{url}", url).replace("{sha256}", sha.upper())
    with (pathlib.Path(a.out) / "PULL_REQUEST.md").open("w", encoding="utf-8", newline="\n") as pull_request:
        pull_request.write(pr)
    print(f"winget manifests for {PACKAGE_ID} {a.version} in {folder} (installer SHA-256 {sha})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
