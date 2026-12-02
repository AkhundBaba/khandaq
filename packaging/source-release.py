#!/usr/bin/env python3
"""Prepare committed release source, including locked Cargo dependencies.

Run after committing and reviewing the release:
  python3 packaging/source-release.py --ref v1.0.3 --out /path/to/release
Requires Git, the pinned Rust toolchain, and access to the locked crate sources.
Does not sign, tag, upload, or change the checkout.
"""

import argparse
import gzip
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def git(*args):
    return subprocess.check_output(["git", "-C", str(ROOT), *args])


def extract_source(archive, destination):
    # Git supplies the archive, but reject links and escaping paths before
    # extraction so this helper cannot write outside its staging directory.
    for member in archive.getmembers():
        parts = Path(member.name).parts
        if member.name.startswith("/") or ".." in parts or not (member.isfile() or member.isdir()):
            raise ValueError("unsupported source archive entry: " + member.name)
    archive.extractall(destination)


def package(stage, output, prefix, epoch):
    with output.open("wb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as compressed:
            with tarfile.open(fileobj=compressed, mode="w|") as archive:
                for path in [stage, *sorted(stage.rglob("*"))]:
                    name = prefix if path == stage else prefix + "/" + path.relative_to(stage).as_posix()
                    info = archive.gettarinfo(str(path), arcname=name)
                    info.uid = info.gid = 0
                    info.uname = info.gname = ""
                    info.mtime = epoch
                    if path.is_file():
                        with path.open("rb") as source:
                            archive.addfile(info, source)
                    else:
                        archive.addfile(info)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ref", default="HEAD")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--offline", action="store_true", help="use cached crate sources only")
    args = parser.parse_args(argv)
    commit = git("rev-parse", "--verify", args.ref + "^{commit}").decode().strip()
    epoch = int(git("show", "-s", "--format=%ct", commit))
    manifest = git("show", commit + ":Cargo.toml").decode()
    version = re.search(r'^version\s*=\s*"([0-9]+\.[0-9]+\.[0-9]+)"', manifest, re.M).group(1)
    args.out.mkdir(parents=True, exist_ok=True)
    output = args.out.resolve() / ("Al-Khandaq-" + version + "-source.tar.gz")
    if output.exists():
        parser.error("output already exists: " + str(output))
    with tempfile.TemporaryDirectory(prefix="khandaq-source-") as temporary:
        temporary = Path(temporary)
        tar = temporary / "source.tar"
        subprocess.run(["git", "-C", str(ROOT), "archive", "--format=tar", "--output=" + str(tar), commit], check=True)
        stage = temporary / "source"
        stage.mkdir()
        with tarfile.open(tar) as source:
            extract_source(source, stage)
        config = stage / ".cargo/config.toml"
        if config.exists():
            parser.error("review existing Cargo source configuration before vendoring")
        command = ["cargo", "vendor", "--locked", "--versioned-dirs", "--sync", "fuzz/Cargo.toml", "vendor"]
        if args.offline:
            command.append("--offline")
        vendor_config = subprocess.check_output(command, cwd=stage).decode()
        config.parent.mkdir(exist_ok=True)
        config.write_text(vendor_config, encoding="utf-8")
        revision = {"version": version, "commit": commit, "source_date_epoch": epoch, "vendored_dependencies": True}
        (stage / "SOURCE-REVISION.json").write_text(json.dumps(revision, indent=2) + "\n", encoding="utf-8")
        # Refuse an incomplete source tree before creating a publishable file.
        for manifest in ["Cargo.toml", "fuzz/Cargo.toml"]:
            subprocess.run(["cargo", "metadata", "--manifest-path", manifest, "--locked", "--offline", "--format-version=1"], cwd=stage, stdout=subprocess.DEVNULL, check=True)
        pending = output.with_suffix(output.suffix + ".partial")
        package(stage, pending, "Al-Khandaq-" + version, epoch)
        pending.rename(output)
    hasher = hashlib.sha256()
    with output.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            hasher.update(chunk)
    digest = hasher.hexdigest()
    output.with_suffix(output.suffix + ".sha256").write_text(digest + "  " + output.name + "\n", encoding="utf-8")
    print(output)
    print("commit=" + commit + " sha256=" + digest)


if __name__ == "__main__":
    main()
