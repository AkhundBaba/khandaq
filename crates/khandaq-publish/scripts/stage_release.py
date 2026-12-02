#!/usr/bin/env python3
"""Assembles the bucket tree for one signed release ("Release 3: publish").

    stage_release.py --kit DRAFT_ASSETS --signed SIGNED_RELEASE_DIR --channel stable \\
        --publish khandaq-publish --timestamp-key ts.key --keys crates/khandaq-update/keys \\
        --files-keys packaging/keys/release-files.pub --out stage/ \\
        [--bucket s3://bucket/prefix] [--archive-fpr FPR] [--allow-dry-run]

KIT is the draft release's assets (release-kit.json, the unsigned packages,
repo-unsigned.zip); SIGNED is signed-release.zip unpacked (from
build-signed-release.ps1 -Stage publish). The result, under --out:

    releases/<v>/...                download area: signed MSI, .deb, .rpm, SBOMs,
                                    SHA256SUMS-*.txt(.sig), install.sh, .kqrelease
    releases/latest.json            the stable release, for the website (stable only)
    <channel>/<v>/<package>         what the update manifest lists
    <channel>/manifest.json(.sig)   signed offline
    <channel>/timestamp.json(.sig)  signed here with the online timestamp key
    apt/, yum/, keys/               repositories (when signed) and public keys

Everything is verified before it is staged: SHA256SUMS against the files and
release-files.pub, the update manifest and timestamp as an agent would
(khandaq-publish verify), the repository signatures with gpgv against the
archive key fingerprint. Packages of an earlier release that the manifest
lists for rollback are fetched from --bucket. Standard library only.
"""
import argparse
import datetime
import hashlib
import json
import pathlib
import shutil
import subprocess
import sys
import zipfile

import r2


def sha256(p):
    return hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()


def run(*cmd):
    r = subprocess.run([str(c) for c in cmd], capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit(f"{' '.join(map(str, cmd[:3]))} failed:\n{r.stdout}{r.stderr}")
    if r.stdout.strip():
        print(r.stdout.strip())
    return r.stdout


def check_sums(folder, sums_file):
    """Every line of a SHA256SUMS file matches its file; returns the names."""
    names = []
    for line in pathlib.Path(sums_file).read_text(encoding="ascii").splitlines():
        if not line.strip():
            continue
        h, name = line.split(None, 1)
        name = name.strip().lstrip("*")
        if "/" in name or "\\" in name or sha256(folder / name) != h:
            raise SystemExit(f"{sums_file}: {name} does not match")
        names.append(name)
    return names


def stage(a):
    kit, signed, out = pathlib.Path(a.kit), pathlib.Path(a.signed), pathlib.Path(a.out)
    if out.exists() and any(out.iterdir()):
        raise SystemExit(f"{out} is not empty")
    info = json.loads((signed / "signed.json").read_text(encoding="utf-8-sig"))
    k = json.loads((kit / "release-kit.json").read_text(encoding="utf-8"))
    v, ch = k["version"], a.channel
    if info["version"] != v:
        raise SystemExit(f"signed-release is for {info['version']}, the kit for {v}")
    if info["channel"] != ch:
        raise SystemExit(f"signed-release was signed for channel {info['channel']}, not {ch}")
    if info.get("dry_run") and not a.allow_dry_run:
        raise SystemExit("signed-release.zip comes from a dry run (-DryRun): never publish it")

    # Download area: kit files, the signed MSI over the unsigned one, the sums.
    rel = out / "releases" / v
    rel.mkdir(parents=True)
    signed_rel = signed / "releases" / v
    for f in k["files"]:
        src = signed_rel / f["name"] if (signed_rel / f["name"]).is_file() else kit / f["name"]
        if src.parent == kit and sha256(src) != f["sha256"]:
            raise SystemExit(f"{f['name']} differs from release-kit.json")
        shutil.copyfile(src, rel / f["name"])
    sums = sorted(signed_rel.glob("SHA256SUMS-*.txt"))
    if len(sums) != 2:
        raise SystemExit("signed-release.zip needs SHA256SUMS-windows.txt and SHA256SUMS-linux.txt")
    listed = set()
    for s in sums:
        shutil.copyfile(s, rel / s.name)
        shutil.copyfile(f"{s}.sig", rel / f"{s.name}.sig")
        listed.update(check_sums(rel, rel / s.name))
    missing = {f["name"] for f in k["files"]} - listed
    if missing:
        raise SystemExit(f"not in any SHA256SUMS: {sorted(missing)}")
    run(a.publish, "verify-files", "--keys", a.files_keys, *[rel / s.name for s in sums])

    # Update channel: the offline-signed manifest and every package it lists.
    chd = out / ch
    chd.mkdir()
    for name in ("manifest.json", "manifest.json.sig"):
        shutil.copyfile(signed / "channel" / ch / name, chd / name)
    m = json.loads((chd / "manifest.json").read_bytes())
    if m.get("kind") != "release" or m.get("channel") != ch or m.get("version") != v:
        raise SystemExit("manifest.json is not this release on this channel")
    bucket = r2.backend(a.bucket) if a.bucket else None
    for art in m["artifacts"]:
        dest = chd / art["path"]
        dest.parent.mkdir(parents=True, exist_ok=True)
        name = art["path"].rsplit("/", 1)[-1]
        if art["path"].startswith(f"{v}/") and (rel / name).is_file():
            shutil.copyfile(rel / name, dest)
        elif not (bucket and bucket.get(f"{ch}/{art['path']}", dest)):
            raise SystemExit(f"{art['path']}: not in this release and not on the bucket (--bucket)")
        if sha256(dest) != art["sha256"] or dest.stat().st_size != art["size"]:
            raise SystemExit(f"{art['path']}: differs from the signed manifest")

    run(a.publish, "timestamp", "--kind", "release", "--dir", chd, "--key", a.timestamp_key)
    keys = pathlib.Path(a.keys)
    verify = [a.publish, "verify", "--kind", "release", "--dir", chd, "--channel", ch,
              "--keys", keys / "release.pub", "--timestamp-keys", keys / "timestamp.pub"]
    if (keys / "recovery.pub").is_file() and any(l.strip() and not l.startswith("#") for l in (keys / "recovery.pub").read_text().splitlines()):
        verify += ["--recovery-keys", keys / "recovery.pub"]
    run(*verify)
    run(a.publish, "bundle", "--kind", "release", "--dir", chd, "--out", rel / f"AlKhandaq-{v}.kqrelease")

    # Repositories: the unsigned tree plus the offline signatures, checked.
    if info.get("repo_signed"):
        with zipfile.ZipFile(kit / "repo-unsigned.zip") as z:
            for n in z.namelist():
                if n.startswith("/") or ".." in n.split("/"):
                    raise SystemExit(f"repo-unsigned.zip: unsafe entry {n}")
            z.extractall(out)
        sig_root = signed / "repo"
        for p in sig_root.rglob("*"):
            if p.is_file():
                dest = out / p.relative_to(sig_root)
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(p, dest)
        check_repo(out, a.archive_fpr)
    else:
        print("warning: repositories not signed (-RepoKey was not given): apt and yum are not published", file=sys.stderr)

    kd = out / "keys"
    kd.mkdir(exist_ok=True)
    shutil.copyfile(a.files_keys, kd / "release-files.pub")
    for n in ("release.pub", "content.pub", "timestamp.pub", "recovery.pub"):
        shutil.copyfile(keys / n, kd / f"update-{n}")

    if ch == "stable":
        base = a.url_base.rstrip("/")
        latest = {
            "version": v,
            "published_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "files": [{"name": p.name, "size": p.stat().st_size, "sha256": sha256(p), "url": f"{base}/releases/{v}/{p.name}"}
                      for p in sorted(rel.iterdir())],
        }
        (out / "releases" / "latest.json").write_text(json.dumps(latest, indent=2) + "\n", encoding="utf-8")
    print(f"staged {v} for channel {ch} in {out}")


def check_repo(out, fpr):
    if not fpr:
        raise SystemExit("--archive-fpr is needed to publish repositories (the archive key's fingerprint)")
    # Absolute: gpgv reads a relative --keyring from GNUPGHOME.
    kr = (out / "keys" / "khandaq-archive-keyring.gpg").resolve().as_posix()
    listing = subprocess.run(["gpg", "--batch", "--with-colons", "--show-keys", kr], capture_output=True, text=True, check=True).stdout
    fprs = [l.split(":")[9] for l in listing.splitlines() if l.startswith("fpr:")]
    if not fprs or fprs[0].upper() != fpr.replace(" ", "").upper():
        raise SystemExit(f"the archive key in the signed release is {fprs[:1]}, not {fpr}")
    for rel in sorted(out.glob("apt/dists/*/InRelease")):
        run("gpgv", "--keyring", kr, rel.as_posix())
        run("gpgv", "--keyring", kr, rel.with_name("Release.gpg").as_posix(), rel.with_name("Release").as_posix())
    for md in sorted(out.glob("yum/repodata/repomd.xml")):
        run("gpgv", "--keyring", kr, md.with_name("repomd.xml.asc").as_posix(), md.as_posix())


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--kit", required=True)
    ap.add_argument("--signed", required=True)
    ap.add_argument("--channel", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--publish", required=True, help="path to khandaq-publish")
    ap.add_argument("--timestamp-key", required=True)
    ap.add_argument("--keys", default="crates/khandaq-update/keys")
    ap.add_argument("--files-keys", default="packaging/keys/release-files.pub")
    ap.add_argument("--bucket", help="where the previous release's packages are (r2.py destination)")
    ap.add_argument("--archive-fpr", help="OpenPGP fingerprint of the apt/yum archive key")
    ap.add_argument("--url-base", default="https://downloads.al-khandaq.com/al-khandaq")
    ap.add_argument("--allow-dry-run", action="store_true", help="dry runs against a test folder only")
    stage(ap.parse_args(argv))
    return 0


if __name__ == "__main__":
    sys.exit(main())
