#!/usr/bin/env python3
"""Signs a fresh timestamp.json for every published channel (daily, CI).

    refresh_timestamps.py --dest s3://bucket/al-khandaq --publish khandaq-publish \\
        --key timestamp.key [--keys crates/khandaq-update/keys] [--channels stable,beta] \\
        [--work DIR] [--warn-days 21]

For each channel and kind (release `<channel>/`, content `content/<channel>/`)
whose manifest is on the bucket: download manifest.json(.sig), sign a new
timestamp with the online timestamp key (7 days, sequence = Unix time),
verify the pair as an agent would, and upload timestamp.json.sig, then
timestamp.json. Channels without a manifest are skipped.

Exit 1 when any channel failed. A manifest that expires within --warn-days
prints a GitHub warning: the owner must re-sign it (`khandaq-publish resign`)
before then, because a timestamp cannot keep an expired manifest alive.
"""
import argparse
import datetime
import json
import pathlib
import subprocess
import sys
import tempfile

import kqrules
import r2


def has_keys(path):
    p = pathlib.Path(path)
    return p.is_file() and any(l.strip() and not l.strip().startswith("#") for l in p.read_text(encoding="utf-8").splitlines())


def refresh(b, publish, key, keys, prefix, kind, channel, work, warn_days):
    d = pathlib.Path(work) / prefix
    for name in ("manifest.json", "manifest.json.sig"):
        if not b.get(f"{prefix}/{name}", d / name):
            return None
    m = json.loads((d / "manifest.json").read_bytes())
    subprocess.run([publish, "timestamp", "--kind", kind, "--dir", str(d), "--key", key], check=True)
    targets = pathlib.Path(keys) / ("release.pub" if kind == "release" else "content.pub")
    cmd = [publish, "verify", "--kind", kind, "--dir", str(d), "--channel", channel,
           "--keys", str(targets), "--timestamp-keys", str(pathlib.Path(keys) / "timestamp.pub")]
    if has_keys(pathlib.Path(keys) / "recovery.pub"):
        cmd += ["--recovery-keys", str(pathlib.Path(keys) / "recovery.pub")]
    # verify also checks every artifact: fetch them (content is small; release
    # packages are checked against the manifest's hashes here once a day).
    # Files with an encoded copy are fetched encoded only (no plain rule text
    # on this disk); verify decodes and checks them in memory.
    for a in m.get("artifacts", []):
        e = kqrules.known(a)
        if e and b.get(f"{prefix}/{e['path']}", d / e["path"]):
            continue
        if not b.get(f"{prefix}/{a['path']}", d / a["path"]):
            raise RuntimeError(f"{prefix}/{a['path']} is listed in the manifest but not on the bucket")
    subprocess.run(cmd, check=True)
    expires = datetime.datetime.fromisoformat(m["expires_at"].replace("Z", "+00:00"))
    left = (expires - datetime.datetime.now(datetime.timezone.utc)).days
    if left < warn_days:
        print(f"::warning::{prefix}/manifest.json expires in {left} days ({m['expires_at']}): re-sign it offline "
              f"(khandaq-publish resign --kind {kind} ...), docs/release-runbook.md")
    # Only the two timestamp files go up, signature first.
    up = pathlib.Path(work) / "upload" / prefix
    up.mkdir(parents=True, exist_ok=True)
    for name in ("timestamp.json.sig", "timestamp.json"):
        (up / name).write_bytes((d / name).read_bytes())
    return m.get("version"), left


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dest", required=True)
    ap.add_argument("--publish", required=True)
    ap.add_argument("--key", required=True)
    ap.add_argument("--keys", default="crates/khandaq-update/keys")
    ap.add_argument("--channels", default="stable,beta")
    ap.add_argument("--work")
    ap.add_argument("--warn-days", type=int, default=21)
    a = ap.parse_args(argv)
    if not has_keys(pathlib.Path(a.keys) / "timestamp.pub"):
        print(f"::notice::{a.keys}/timestamp.pub is empty: no update keys yet (O2), nothing to timestamp")
        return 0
    b = r2.backend(a.dest)
    work = a.work or tempfile.mkdtemp(prefix="kq-ts-")
    failed, done = [], 0
    for ch in [c for c in a.channels.split(",") if c]:
        for kind, prefix in (("release", ch), ("content", f"content/{ch}")):
            try:
                got = refresh(b, a.publish, a.key, a.keys, prefix, kind, ch, work, a.warn_days)
            except Exception as e:  # noqa: BLE001 - the other channels still get their timestamp
                failed.append(f"{prefix}: {e}")
                print(f"::error::{prefix}: {e}")
                continue
            if got is None:
                print(f"skip {prefix}: no manifest")
                continue
            done += 1
            print(f"ok {prefix}: {kind} {got[0]}, manifest valid {got[1]} more days")
    up = pathlib.Path(work) / "upload"
    if up.exists():
        r2.upload(str(up), a.dest)
    if failed:
        return 1
    if not done:
        print("::notice::no published channel to timestamp")
    return 0


if __name__ == "__main__":
    sys.exit(main())
