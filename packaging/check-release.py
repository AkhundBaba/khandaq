#!/usr/bin/env python3
"""Refuses release binaries that could sign or accept development licences.

    python3 packaging/check-release.py target/release/khandaq-agent.exe target/release/khandaq.exe ...

Tests generate a process-local licence key rather than reading a committed
private fixture. This check fails when:

- a binary contains a serialized licence signing seed (`KQS1.` plus 43 base64url characters), or
- `cargo tree` shows the `dev-key` feature of khandaq-licence enabled for a
  shipped package in a normal (non-dev) build.

The legacy development public key remains available for recognising development
licences; ordinary release builds do not trust it or generated test keys.
Run by packaging/build-windows.ps1, packaging/build-linux.sh and CI (release-check).
"""
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SIGNING_SEED = re.compile(rb"KQS1\.[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])")
SHIPPED = ["khandaq-agent", "khandaq-cli", "khandaq-tray", "khandaq-app"]


def feature_leaks(packages):
    """Shipped packages whose normal build enables khandaq-licence/dev-key."""
    leaks = []
    for pkg in packages:
        out = subprocess.run(
            ["cargo", "tree", "--locked", "-p", pkg, "-e", "features,normal", "-i", "khandaq-licence"],
            cwd=ROOT, capture_output=True, text=True,
        )
        if out.returncode != 0:
            # The package does not depend on khandaq-licence at all.
            if "did not match any packages" in out.stderr or "nothing to print" in out.stderr:
                continue
            sys.exit(f"cargo tree failed for {pkg}:\n{out.stderr}")
        if 'feature "dev-key"' in out.stdout:
            leaks.append(pkg)
    return leaks


def main(argv):
    if not argv:
        sys.exit(__doc__)
    bad = []
    for name in argv:
        data = pathlib.Path(name).read_bytes()
        if SIGNING_SEED.search(data):
            bad.append(name)
    for name in bad:
        print(f"FAIL {name}: contains a serialized licence signing seed", file=sys.stderr)
    leaks = feature_leaks(SHIPPED)
    for pkg in leaks:
        print(f"FAIL {pkg}: enables khandaq-licence/dev-key in a normal build", file=sys.stderr)
    if bad or leaks:
        return 1
    print(f"ok: {len(argv)} binaries free of the development licence key; dev-key off for {', '.join(SHIPPED)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
