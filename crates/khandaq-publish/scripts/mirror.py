#!/usr/bin/env python3
"""Exports a mirror folder for air-gapped or internal networks.

    mirror.py --base https://downloads.al-khandaq.com/al-khandaq --out D:\\khandaq-mirror \\
        [--channel stable] [--platform windows-x86_64] [--no-content] [--no-release] \\
        [--verify khandaq-publish --keys crates/khandaq-update/keys] [--legacy-plain]

Copies, for each channel, the release channel (`<channel>/`) and the content
channel (`content/<channel>/`): the four signed files and every artifact the
manifest lists, each checked against its size and SHA-256. The result has the
update server's layout, so agents use it as `[update] mirror = "D:\\khandaq-mirror"`
(a folder, a UNC path, or any web server serving it). Agents verify every
signature themselves; with --verify the export also runs `khandaq-publish
verify` on each channel before it reports success.

Content files with an `encoded` copy (the YARA rules; packaging/UPDATES.md,
"Encoded rules on disk") are mirrored encoded only: antivirus products
quarantine plain rule text, which would empty the mirror's rules. Each is
checked against its signed encoded hash, decoded in memory and checked
against the plain hash; a plain copy left by an older export is removed.
Agents from 1.0.3 read the encoded copy. --legacy-plain also writes the
plain file, for agents up to 1.0.2 (on a machine whose antivirus leaves it).

Run it again to refresh: unchanged files are kept, files the new manifest
no longer lists are left in place (old N-1 packages stay useful). Copy the
folder to the offline network at least weekly; the daily timestamp expires
after 7-8 days for online agents (imports and folder mirrors are checked the
same way, so refresh the mirror before agents call it stale).
Standard library only.
"""
import argparse
import hashlib
import json
import pathlib
import subprocess
import sys
import urllib.error
import urllib.request

import kqrules

SIGNED = ["manifest.json.sig", "manifest.json", "timestamp.json.sig", "timestamp.json"]
UA = "khandaq-mirror/1"


def fetch(base, rel):
    """Bytes of `rel` under `base` (URL or folder); None when missing."""
    if base.startswith(("http://", "https://")):
        req = urllib.request.Request(f"{base.rstrip('/')}/{rel}", headers={"User-Agent": UA})
        try:
            with urllib.request.urlopen(req, timeout=300) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            raise
    if base.startswith("file://"):
        base = base[len("file://"):]
    p = pathlib.Path(base) / rel
    return p.read_bytes() if p.is_file() else None


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def safe(rel):
    parts = rel.split("/")
    if not rel or rel.startswith("/") or "\\" in rel or any(p in ("", ".", "..") for p in parts) or ":" in parts[0]:
        raise ValueError(f"unsafe artifact path {rel!r}")
    return rel


def write(dest, data):
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(dest.name + ".part")
    tmp.write_bytes(data)
    tmp.replace(dest)


def matches(dest, entry):
    return dest.is_file() and dest.stat().st_size == entry["size"] and sha256(dest.read_bytes()) == entry["sha256"]


def encoded(base, out, prefix, a, e, legacy_plain):
    """Mirrors an artifact with an encoded copy: the encoded file only (plus
    the plain one with legacy_plain). Plain text stays in memory otherwise."""
    enc_rel, plain_rel = f"{prefix}/{safe(e['path'])}", f"{prefix}/{safe(a['path'])}"
    enc_dest, plain_dest = pathlib.Path(out) / enc_rel, pathlib.Path(out) / plain_rel
    if matches(enc_dest, e):
        data = enc_dest.read_bytes()
    else:
        data = fetch(base, enc_rel)
        if data is None:
            # A server without the encoded copy: encoding is deterministic, so
            # the plain file encoded here must give the signed encoded hash.
            plain = fetch(base, plain_rel)
            if plain is None:
                raise ValueError(f"{enc_rel}: listed in the manifest but missing on the server")
            kqrules.check(a, plain, plain_rel)
            data = kqrules.encode(plain)
    plain = kqrules.plain_of(a, data)  # checks both hashes; decodes in memory
    if not matches(enc_dest, e):
        write(enc_dest, data)
    if legacy_plain:
        if not matches(plain_dest, a):
            write(plain_dest, plain)
    elif plain_dest.exists():
        plain_dest.unlink()
        print(f"removed {plain_rel}: plain rule text (the encoded {e['path']} replaces it)")


def channel(base, out, prefix, platforms, legacy_plain=False):
    """Copies one channel folder; returns (version, number of artifacts)."""
    signed = {}
    for name in SIGNED:
        data = fetch(base, f"{prefix}/{name}")
        if data is None:
            return None
        signed[name] = data
    manifest = json.loads(signed["manifest.json"])
    ts = json.loads(signed["timestamp.json"])
    if ts.get("manifest", {}).get("sha256") != sha256(signed["manifest.json"]):
        raise ValueError(f"{prefix}: timestamp.json names another manifest (the server is mid-upload; try again)")
    count = 0
    for a in manifest.get("artifacts", []):
        if platforms and manifest.get("kind") == "release" and a.get("platform") not in platforms:
            continue
        e = kqrules.known(a)
        if e:
            encoded(base, out, prefix, a, e, legacy_plain)
            count += 1
            continue
        rel = f"{prefix}/{safe(a['path'])}"
        dest = pathlib.Path(out) / rel
        if matches(dest, a):
            count += 1
            continue
        data = fetch(base, rel)
        if data is None:
            raise ValueError(f"{rel}: listed in the manifest but missing on the server")
        if len(data) != a["size"] or sha256(data) != a["sha256"]:
            raise ValueError(f"{rel}: size or SHA-256 differs from the manifest")
        write(dest, data)
        count += 1
    # The signed files last, as on the server.
    for name in SIGNED:
        dest = pathlib.Path(out) / prefix / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(signed[name])
    return manifest.get("version"), count


def verify(tool, keys, out, kind, prefix, ch, partial=False):
    keys = pathlib.Path(keys)
    targets = keys / ("release.pub" if kind == "release" else "content.pub")
    cmd = [tool, "verify", "--kind", kind, "--dir", str(pathlib.Path(out) / prefix), "--channel", ch,
           "--keys", str(targets), "--timestamp-keys", str(keys / "timestamp.pub")]
    if partial:
        cmd.append("--present-only")
    if (keys / "recovery.pub").is_file():
        cmd += ["--recovery-keys", str(keys / "recovery.pub")]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise ValueError(f"{prefix}: {r.stderr.strip() or r.stdout.strip()}")
    print(r.stdout.strip())


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base", required=True, help="update server base URL or folder")
    ap.add_argument("--out", required=True)
    ap.add_argument("--channel", action="append", help="default: stable")
    ap.add_argument("--platform", action="append", default=[], help="release packages for these platforms only")
    ap.add_argument("--no-content", action="store_true")
    ap.add_argument("--no-release", action="store_true")
    ap.add_argument("--verify", metavar="KHANDAQ_PUBLISH", help="path to khandaq-publish, to verify each channel")
    ap.add_argument("--keys", default="crates/khandaq-update/keys", help="folder with release/content/timestamp/recovery .pub")
    ap.add_argument("--legacy-plain", action="store_true",
                    help="also write plain rule text, for agents up to 1.0.2 (antivirus products quarantine it)")
    a = ap.parse_args(argv)
    found = 0
    for ch in a.channel or ["stable"]:
        for kind, prefix, skip in (("release", ch, a.no_release), ("content", f"content/{ch}", a.no_content)):
            if skip:
                continue
            got = channel(a.base, a.out, prefix, a.platform, a.legacy_plain)
            if got is None:
                print(f"skip {prefix}: not published")
                continue
            found += 1
            print(f"ok {prefix}: {kind} {got[0]}, {got[1]} artifacts")
            if a.verify:
                verify(a.verify, a.keys, a.out, kind, prefix, ch, partial=bool(a.platform) and kind == "release")
    if not found:
        print("nothing found at the base", file=sys.stderr)
        return 1
    # Keys and a note for whoever finds the folder.
    note = pathlib.Path(a.out) / "README.txt"
    note.write_text(
        "Al-Khandaq update mirror. Point agents at this folder with [update] mirror = \"<path>\".\n"
        "Every file is checked by the agent against signed manifests; do not edit anything here.\n"
        "Refresh at least weekly with mirror.py (docs/release-runbook.md, 'Mirror export').\n",
        encoding="utf-8",
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
