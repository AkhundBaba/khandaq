#!/usr/bin/env python3
"""Check signing-kit metadata and fixed binary paths before packaging."""

import argparse
import hashlib
import json
from pathlib import Path
import stat
import sys


def inventory(folder):
    records = {}
    paths = [folder / "metadata.json"]
    if (folder / "app-notarization.json").exists():
        paths.append(folder / "app-notarization.json")
    for name in ("root", "scripts"):
        base = folder / name
        if base.is_symlink() or not base.is_dir():
            raise ValueError(f"signing-kit {name} must be a directory")
        paths.extend([base, *base.rglob("*")])
    for path in sorted(paths):
        relative = path.relative_to(folder).as_posix()
        if relative == "root/usr/local/libexec/al-khandaq/khandaq-binaries.sha256.sig":
            if path.is_symlink() or not path.is_file():
                raise ValueError("the returned integrity signature must be a regular file")
            continue  # Returned by the offline signer after this inventory is made.
        mode = stat.S_IMODE(path.lstat().st_mode)
        if path.is_symlink():
            target = path.readlink().as_posix()
            if relative != "root/usr/local/bin/khandaq-agent" or target != "../libexec/al-khandaq/khandaq-agent":
                raise ValueError(f"unexpected signing-kit link: {relative}")
            records[relative] = {"link": target}
        elif path.is_file():
            records[relative] = {"mode": mode, "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
        elif path.is_dir():
            records[relative] = {"mode": mode, "directory": True}
        else:
            raise ValueError(f"unexpected signing-kit file type: {relative}")
    return records


def verify(folder, version, profile, agent_only):
    metadata = json.loads((folder / "metadata.json").read_text())
    if (metadata.get("version"), metadata.get("profile"), metadata.get("agent_only")) != (version, profile, agent_only):
        raise ValueError("signing kit version, profile or installer variant does not match")
    archs = metadata.get("archs")
    if archs not in ("arm64", "x86_64", "arm64 + x86_64"):
        raise ValueError("unrecognised signing-kit architecture")
    if json.loads((folder / "signing-kit.json").read_text()) != inventory(folder):
        raise ValueError("signing-kit contents or permissions changed")
    payload = folder / "root"
    if (payload / "Applications/Al-Khandaq.app").is_dir() != (not agent_only):
        raise ValueError("signing-kit app does not match the installer variant")
    libexec = payload / "usr/local/libexec/al-khandaq"
    programs = {
        "khandaq-agent": libexec / "khandaq-agent",
        "khandaq-scan-worker": libexec / "khandaq-scan-worker",
        "khandaq": payload / "usr/local/bin/khandaq",
    }
    if not agent_only:
        programs["khandaq-approve"] = libexec / "khandaq-approve"
    recorded = {}
    for line in (libexec / "khandaq-binaries.sha256").read_text().splitlines():
        digest, name = line.split()
        if name in recorded or name not in programs:
            raise ValueError("duplicate or unexpected binary in signing-kit manifest")
        recorded[name] = digest
    if set(recorded) != set(programs):
        raise ValueError("signing-kit manifest is missing a binary")
    for name, path in programs.items():
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"signing-kit binary is missing or linked: {name}")
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        if recorded[name] != digest:
            raise ValueError(f"signing-kit binary changed: {name}")
    return archs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--version", required=True)
    parser.add_argument("--profile", required=True)
    parser.add_argument("--agent-only", action="store_true")
    parser.add_argument("--write-inventory", action="store_true")
    args = parser.parse_args()
    try:
        if args.write_inventory:
            (args.folder / "signing-kit.json").write_text(json.dumps(inventory(args.folder), indent=2) + "\n")
        print(verify(args.folder, args.version, args.profile, args.agent_only))
    except (OSError, ValueError, KeyError) as error:
        parser.exit(1, f"invalid signing kit: {error}\n")


if __name__ == "__main__":
    main()
