#!/usr/bin/env python3
"""The daily content bundle, end to end ("Updates: daily content").

    publish_content.py build --dest DEST --publish khandaq-publish --content-key c.key \\
        --timestamp-key t.key --feeds feeds/ --corpus DIR [--corpus DIR ...] \\
        [--channel stable] [--keys crates/khandaq-update/keys] [--work DIR] [--keep 7] [--no-upload]
    publish_content.py rollback --dest DEST --publish ... --content-key ... --timestamp-key ... [--channel stable]

build: takes the feeds fetch_feeds.py downloaded (KEV, EPSS, LOLDrivers,
YARA Forge, NVD pages), turns the NVD pages into the OSV subset, and runs
`khandaq-publish content`: the Forge rules are licence-filtered, test-compiled
next to the built-in rules and scanned against the false-positive corpus
before anything is signed. The bundle is signed with the content key (it can
change rules and data, never code), timestamped, verified as an agent would,
and uploaded (files first, manifest and timestamp last). The offline copy goes
to `content/<channel>/bundles/<version>.kqbundle`; `bundles/index.json` lists
the newest --keep bundles, older ones are deleted. Those kept bundles are
the rollback points.

Rule text is never written to disk plain (packaging/UPDATES.md, "Encoded
rules on disk"): the feeds, the staging folder and the .kqbundle hold
`kqrules1`-encoded copies only. The plain `rules/forge.yar` that agents up
to 1.0.2 download is decoded in memory, checked against the signed manifest
and uploaded from memory.

rollback: re-publishes the previous bundle (the second entry of
bundles/index.json) with a new sequence and timestamp, so agents that took
the bad one move back. Disable the daily workflow first or the next run
publishes a fresh bundle again.
"""
import argparse
import datetime
import hashlib
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile
import zipfile

import kqrules
import r2

HERE = pathlib.Path(__file__).resolve().parent


def sh(*cmd):
    print("+ " + " ".join(str(c) for c in cmd[:6]) + (" ..." if len(cmd) > 6 else ""))
    subprocess.run([str(c) for c in cmd], check=True)


def has_keys(path):
    p = pathlib.Path(path)
    return p.is_file() and any(l.strip() and not l.strip().startswith("#") for l in p.read_text(encoding="utf-8").splitlines())


def verify(a, chd):
    keys = pathlib.Path(a.keys)
    cmd = [a.publish, "verify", "--kind", "content", "--dir", chd, "--channel", a.channel,
           "--keys", keys / "content.pub", "--timestamp-keys", keys / "timestamp.pub"]
    if has_keys(keys / "recovery.pub"):
        cmd += ["--recovery-keys", keys / "recovery.pub"]
    sh(*cmd)


def index_of(b, prefix, work):
    p = pathlib.Path(work) / "index.json"
    if b.get(f"{prefix}/bundles/index.json", p):
        return json.loads(p.read_text(encoding="utf-8"))
    return {"bundles": []}


def server_plain(chd, prefix):
    """(key, bytes) of the plain files the server serves next to their
    encoded copies, decoded in memory from the staged encoded files and
    checked against the manifest. Nothing is written to disk."""
    man = json.loads((chd / "manifest.json").read_bytes())
    out = []
    for x in man.get("artifacts", []):
        e = kqrules.known(x)
        if e and not (chd / x["path"]).exists():
            out.append((f"{prefix}/{x['path']}", kqrules.plain_of(x, (chd / e["path"]).read_bytes())))
    return out


def upload_and_prune(a, b, stage, prefix, index):
    keep = index["bundles"][: a.keep]
    (stage / prefix / "bundles").mkdir(parents=True, exist_ok=True)
    (stage / prefix / "bundles" / "index.json").write_text(json.dumps({"bundles": keep}, indent=2) + "\n", encoding="utf-8")
    extra = server_plain(stage / prefix, prefix)
    if a.no_upload:
        print(f"--no-upload: staged in {stage}" + "".join(f"; {k} would be uploaded from memory" for k, _ in extra))
        return
    r2.upload(str(stage), a.dest, extra=extra)
    names = {e["file"] for e in keep}
    for k in b.list(f"{prefix}/bundles/"):
        n = k.rsplit("/", 1)[-1]
        if n.endswith(".kqbundle") and n not in names:
            b.delete(k)
            print(f"pruned {k}")


def build(a):
    feeds, now = pathlib.Path(a.feeds), datetime.datetime.now(datetime.timezone.utc)
    work = pathlib.Path(a.work or tempfile.mkdtemp(prefix="kq-content-"))
    stage = work / "stage"
    if stage.exists():
        shutil.rmtree(stage)
    prefix = f"content/{a.channel}"
    b = r2.backend(a.dest)
    sequence = int(now.timestamp())
    version = a.version or now.strftime("%Y.%m.%d.") + str(int(now.strftime("%H%M")))
    cmd = [a.publish, "content", "--key", a.content_key, "--channel", a.channel, "--sequence", sequence,
           "--version", version, "--out", stage, "--timestamp-key", a.timestamp_key,
           "--bundle", stage / prefix / "bundles" / f"{version}.kqbundle"]
    for c in a.corpus:
        cmd += ["--corpus", c]
    have = []
    for name in ("yara-rules-core.kqr", "yara-rules-core.yar"):  # .yar: feeds fetched before 1.0.3
        if (feeds / "forge" / name).is_file():
            cmd += ["--forge", feeds / "forge" / name]
            have.append("forge")
            break
    for flag, name in (("--kev", "cisa_kev.json"), ("--epss", "epss_scores.csv"), ("--loldrivers", "loldrivers.json")):
        if (feeds / name).is_file():
            cmd += [flag, feeds / name]
            have.append(name)
    nvd = feeds / "nvd"
    if nvd.is_dir() and any(nvd.glob("*.json")):
        osv = work / "osv_apps.json"
        sh(a.publish, "osv-subset", "--nvd", nvd, "--out", osv)
        cmd += ["--osv", osv]
        have.append("osv")
    for r in a.own_rules:
        cmd += ["--own-rules", r]
    for s in a.sigma:
        cmd += ["--sigma", s]
    if "forge" not in have and not a.own_rules:
        raise SystemExit("no rules to publish (YARA Forge failed to download?): not publishing a bundle without rules")
    (stage / prefix / "bundles").mkdir(parents=True, exist_ok=True)
    sh(*cmd)
    chd = stage / prefix
    verify(a, chd)
    bundle = chd / "bundles" / f"{version}.kqbundle"
    index = index_of(b, prefix, work)
    index["bundles"] = [e for e in index["bundles"] if e["file"] != bundle.name]
    index["bundles"].insert(0, {
        "version": version, "sequence": sequence, "file": bundle.name,
        "sha256": hashlib.sha256(bundle.read_bytes()).hexdigest(), "size": bundle.stat().st_size,
        "issued_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "inputs": have,
    })
    upload_and_prune(a, b, stage, prefix, index)
    print(f"content {version} (sequence {sequence}) on {a.channel}: {', '.join(have)}")


def rollback(a):
    work = pathlib.Path(a.work or tempfile.mkdtemp(prefix="kq-rollback-"))
    prefix = f"content/{a.channel}"
    b = r2.backend(a.dest)
    index = index_of(b, prefix, work)
    if len(index["bundles"]) < 2:
        raise SystemExit("no previous bundle in bundles/index.json")
    cur, prev = index["bundles"][0], index["bundles"][1]
    src = work / prev["file"]
    if not b.get(f"{prefix}/bundles/{prev['file']}", src):
        raise SystemExit(f"{prev['file']} is not on the bucket")
    stage = work / "stage"
    chd = stage / prefix
    with zipfile.ZipFile(src) as z:
        man = json.loads(z.read("manifest.json"))
        listed = set(z.namelist())
        def stored(x):
            # The encoded copy where the bundle has it (never the plain text).
            e = kqrules.known(x)
            return e["path"] if e and e["path"] in listed else x["path"]

        names = ["manifest.json", "manifest.json.sig"] + [stored(x) for x in man["artifacts"]]
        for n in names:
            if n.startswith("/") or ".." in n.split("/"):
                raise SystemExit(f"unsafe path {n} in {prev['file']}")
            (chd / n).parent.mkdir(parents=True, exist_ok=True)
            (chd / n).write_bytes(z.read(n))
    sequence = int(datetime.datetime.now(datetime.timezone.utc).timestamp())
    sh(a.publish, "resign", "--kind", "content", "--dir", chd, "--key", a.content_key, "--sequence", sequence, "--valid-days", 180)
    sh(a.publish, "timestamp", "--kind", "content", "--dir", chd, "--key", a.timestamp_key)
    verify(a, chd)
    index["bundles"][0] = dict(cur, rolled_back=True)
    index["bundles"].insert(0, dict(prev, sequence=sequence, rollback_of=cur["version"]))
    upload_and_prune(a, b, stage, prefix, index)
    print(f"rolled {a.channel} back from {cur['version']} to {prev['version']} (sequence {sequence})")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("build", "rollback"):
        p = sub.add_parser(name)
        p.add_argument("--dest", required=True)
        p.add_argument("--publish", required=True)
        p.add_argument("--content-key", required=True)
        p.add_argument("--timestamp-key", required=True)
        p.add_argument("--channel", default="stable")
        p.add_argument("--keys", default="crates/khandaq-update/keys")
        p.add_argument("--work")
        p.add_argument("--keep", type=int, default=7)
        p.add_argument("--no-upload", action="store_true")
        if name == "build":
            p.add_argument("--feeds", required=True)
            p.add_argument("--corpus", action="append", required=True)
            p.add_argument("--own-rules", action="append", default=[])
            p.add_argument("--sigma", action="append", default=[])
            p.add_argument("--version", help="label (default: YYYY.MM.DD.HHMM)")
    a = ap.parse_args(argv)
    if a.keep < 2:
        ap.error("--keep at least 2 (the previous bundle is the rollback point)")
    (build if a.cmd == "build" else rollback)(a)
    return 0


if __name__ == "__main__":
    sys.exit(main())
