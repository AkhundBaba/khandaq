#!/usr/bin/env python3
"""Uploads a staged tree to the update bucket in a safe order, with cache headers.

    r2.py upload --src staged/ --dest s3://khandaq-updates/al-khandaq [--plan]
    r2.py upload --src staged/ --dest C:\\dry-run\\bucket\\al-khandaq
    r2.py fetch  --dest <dest> --out dir/ stable/manifest.json content/stable/manifest.json ...
    r2.py list   --dest <dest> --prefix content/stable/bundles/
    r2.py delete --dest <dest> content/stable/bundles/2026.11.01.1.kqbundle

DEST is a local folder (dry runs, mirrors) or an S3-compatible URL
`s3://<bucket>/<prefix>`. S3 goes through the AWS CLI, configured only from the
environment, so the same code serves Cloudflare R2 or any other S3 service:

    AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY   the bucket's API token (CI secrets)
    S3_ENDPOINT        e.g. https://<account id>.r2.cloudflarestorage.com (CI variable)
    AWS_DEFAULT_REGION "auto" for R2

Upload order (packaging/UPDATES.md): everything else first, then repository
indexes, then per channel `manifest.json.sig`, `manifest.json`,
`timestamp.json.sig` and `timestamp.json` last, so no client ever sees a
signature or timestamp naming a file that is not there yet.

Plain rule text is never staged on disk (packaging/UPDATES.md, "Encoded
rules on disk"): `upload(..., extra=[(key, bytes)])` uploads such files from
memory (S3: `aws s3 cp -` from stdin). A folder destination on Windows skips
them, since the antivirus would quarantine them there; agents from 1.0.3
read the encoded copy next to it.

Cache-Control per object (the CDN in front of the bucket honours it):
    immutable (versioned packages, bundles, pool)  public, max-age=31536000, immutable
    signed channel files, repo indexes, latest.json public, max-age=60, must-revalidate
    content files at fixed paths, keys             public, max-age=300
Standard library only.
"""
import argparse
import json
import mimetypes
import os
import pathlib
import shutil
import subprocess
import sys

IMMUTABLE = "public, max-age=31536000, immutable"
FRESH = "public, max-age=60, must-revalidate"
SHORT = "public, max-age=300"

TYPES = {
    ".json": "application/json",
    ".sig": "text/plain; charset=utf-8",
    ".asc": "text/plain; charset=utf-8",
    ".gpg": "application/pgp-signature",
    ".txt": "text/plain; charset=utf-8",
    ".pub": "text/plain; charset=utf-8",
    ".yar": "text/plain; charset=utf-8",
    ".kqr": "application/octet-stream",
    ".yml": "text/yaml; charset=utf-8",
    ".yaml": "text/yaml; charset=utf-8",
    ".csv": "text/csv; charset=utf-8",
    ".sh": "text/x-shellscript; charset=utf-8",
    ".msi": "application/x-msi",
    ".exe": "application/vnd.microsoft.portable-executable",
    ".deb": "application/vnd.debian.binary-package",
    ".rpm": "application/x-rpm",
    ".zip": "application/zip",
    ".kqbundle": "application/zip",
    ".kqrelease": "application/zip",
    ".gz": "application/gzip",
    ".xz": "application/x-xz",
    ".xml": "application/xml",
    ".repo": "text/plain; charset=utf-8",
    ".list": "text/plain; charset=utf-8",
    ".sources": "text/plain; charset=utf-8",
}

SIGNED = {"manifest.json.sig": 2, "manifest.json": 3, "timestamp.json.sig": 4, "timestamp.json": 5}
APT_INDEX = {"Release.gpg": 2, "InRelease": 3, "Release": 4}


def content_type(rel):
    name = rel.rsplit("/", 1)[-1]
    if name in ("Release", "InRelease", "Packages"):
        return "text/plain; charset=utf-8"
    ext = "." + name.rsplit(".", 1)[-1] if "." in name else ""
    return TYPES.get(ext) or mimetypes.guess_type(name)[0] or "application/octet-stream"


def cache_control(rel):
    parts = rel.split("/")
    name = parts[-1]
    if name in SIGNED or name == "latest.json":
        return FRESH
    if parts[0] == "apt":
        return IMMUTABLE if "pool" in parts else FRESH
    if parts[0] == "yum":
        return IMMUTABLE if name.endswith(".rpm") or ("repodata" in parts and name != "repomd.xml" and name != "repomd.xml.asc") else FRESH
    if parts[0] == "releases" and len(parts) > 2:
        return IMMUTABLE
    if parts[0] == "content":
        if "bundles" in parts and name == "index.json":
            return FRESH
        return IMMUTABLE if "bundles" in parts else SHORT
    # <channel>/<version>/<package>
    if len(parts) == 3 and parts[1][:1].isdigit():
        return IMMUTABLE
    return SHORT


def content_disposition(rel):
    """`attachment` for the files people download from the website (releases/<version>/...).

    Without it browsers open text-like files (install.sh, SHA256SUMS-*.txt, *.sig)
    in a tab instead of saving them, and the website's `download` attribute cannot
    help: it is ignored for links to another origin. Update files the app fetches
    are left alone (the header means nothing to a program, and they never need it).
    """
    parts = rel.split("/")
    if parts[0] == "releases" and len(parts) > 2:
        name = parts[-1].replace('"', "")
        return f'attachment; filename="{name}"'
    return None


def phase(rel):
    """Upload phase: lower goes first."""
    parts = rel.split("/")
    name = parts[-1]
    if name in SIGNED:
        return 10 + SIGNED[name]
    if parts[0] == "apt" and "dists" in parts:
        return 5 + APT_INDEX.get(name, 0)
    if parts[0] == "yum" and "repodata" in parts:
        return {"repomd.xml.asc": 6, "repomd.xml": 7}.get(name, 5)
    if name == "latest.json":
        return 9
    return 0


def plan(src, extra=()):
    root = pathlib.Path(src)
    files = sorted({p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()} | {k for k, _ in extra})
    # Channel folders in a stable order; the timestamp of every channel comes after all manifests.
    return sorted(files, key=lambda r: (phase(r), r))


class Folder:
    def __init__(self, root):
        self.root = pathlib.Path(root)

    def put(self, local, rel, ctype, cache, disposition=None):
        dest = self.root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest.with_name(dest.name + ".part")
        shutil.copyfile(local, tmp)
        os.replace(tmp, dest)

    def put_bytes(self, data, rel, ctype, cache, disposition=None):
        if os.name == "nt":
            print(f"skip {rel}: plain rule text, not written to a Windows folder (the encoded copy is there)")
            return
        dest = self.root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest.with_name(dest.name + ".part")
        tmp.write_bytes(data)
        os.replace(tmp, dest)

    def get(self, rel, out):
        p = self.root / rel
        if not p.is_file():
            return False
        pathlib.Path(out).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(p, out)
        return True

    def list(self, prefix):
        base = self.root / prefix
        if not base.exists():
            return []
        return sorted(p.relative_to(self.root).as_posix() for p in base.rglob("*") if p.is_file())

    def delete(self, rel):
        p = self.root / rel
        if p.is_file():
            p.unlink()


class S3:
    def __init__(self, url, run=subprocess.run):
        rest = url[len("s3://"):]
        self.bucket, _, self.prefix = rest.partition("/")
        self.prefix = self.prefix.strip("/")
        self.run = run
        endpoint = os.environ.get("S3_ENDPOINT", "").strip()
        self.base = ["aws"] + (["--endpoint-url", endpoint] if endpoint else [])

    def key(self, rel):
        return f"{self.prefix}/{rel}" if self.prefix else rel

    def aws(self, args, check=True):
        r = self.run(self.base + args, capture_output=True, text=True)
        if check and r.returncode != 0:
            raise RuntimeError(f"aws {' '.join(args[:3])}: {r.stderr.strip()}")
        return r

    def put(self, local, rel, ctype, cache, disposition=None):
        self.aws(["s3api", "put-object", "--bucket", self.bucket, "--key", self.key(rel), "--body", str(local),
                  "--content-type", ctype, "--cache-control", cache]
                 + (["--content-disposition", disposition] if disposition else []))

    def put_bytes(self, data, rel, ctype, cache, disposition=None):
        """From memory, through stdin: nothing is written to disk."""
        r = self.run(self.base + ["s3", "cp", "-", f"s3://{self.bucket}/{self.key(rel)}", "--content-type", ctype,
                                  "--cache-control", cache, "--only-show-errors"]
                     + (["--content-disposition", disposition] if disposition else []), input=data, capture_output=True)
        if r.returncode != 0:
            err = r.stderr.decode("utf-8", "replace") if isinstance(r.stderr, bytes) else r.stderr
            raise RuntimeError(f"aws s3 cp {rel}: {err.strip()}")

    def get(self, rel, out):
        pathlib.Path(out).parent.mkdir(parents=True, exist_ok=True)
        r = self.aws(["s3api", "get-object", "--bucket", self.bucket, "--key", self.key(rel), str(out)], check=False)
        if r.returncode != 0:
            if "NoSuchKey" in r.stderr or "Not Found" in r.stderr or "404" in r.stderr:
                return False
            raise RuntimeError(f"get {rel}: {r.stderr.strip()}")
        return True

    def list(self, prefix):
        r = self.aws(["s3api", "list-objects-v2", "--bucket", self.bucket, "--prefix", self.key(prefix), "--output", "json"])
        items = json.loads(r.stdout or "{}").get("Contents") or []
        strip = len(self.prefix) + 1 if self.prefix else 0
        return sorted(i["Key"][strip:] for i in items)

    def delete(self, rel):
        self.aws(["s3api", "delete-object", "--bucket", self.bucket, "--key", self.key(rel)])


def backend(dest):
    return S3(dest) if dest.startswith("s3://") else Folder(dest)


def upload(src, dest, only_plan=False, log=None, extra=()):
    """Uploads `src` in the safe order; `extra` (key, bytes) go from memory."""
    from_memory = dict(extra)
    order = plan(src, extra)
    b = None if only_plan else backend(dest)
    lines = []
    for rel in order:
        line = {"key": rel, "content_type": content_type(rel), "cache_control": cache_control(rel), "phase": phase(rel)}
        disposition = content_disposition(rel)
        if disposition:
            line["content_disposition"] = disposition
        lines.append(line)
        if b and rel in from_memory:
            b.put_bytes(from_memory[rel], rel, line["content_type"], line["cache_control"], disposition)
        elif b:
            b.put(pathlib.Path(src) / rel, rel, line["content_type"], line["cache_control"], disposition)
        print(f"{'plan' if only_plan else 'put '} [{line['phase']:>2}] {rel}  ({line['cache_control']})")
    if log:
        pathlib.Path(log).write_text("".join(json.dumps(l) + "\n" for l in lines), encoding="utf-8")
    print(f"{len(order)} objects {'planned' if only_plan else 'uploaded to ' + dest}")
    return lines


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    u = sub.add_parser("upload")
    u.add_argument("--src", required=True)
    u.add_argument("--dest", required=True)
    u.add_argument("--plan", action="store_true", help="print the order and headers, upload nothing")
    u.add_argument("--log", help="write the upload plan as JSON lines")
    f = sub.add_parser("fetch")
    f.add_argument("--dest", required=True)
    f.add_argument("--out", required=True)
    f.add_argument("keys", nargs="+")
    ls = sub.add_parser("list")
    ls.add_argument("--dest", required=True)
    ls.add_argument("--prefix", default="")
    d = sub.add_parser("delete")
    d.add_argument("--dest", required=True)
    d.add_argument("keys", nargs="+")
    a = ap.parse_args(argv)
    if a.cmd == "upload":
        upload(a.src, a.dest, a.plan, a.log)
    elif a.cmd == "fetch":
        b = backend(a.dest)
        for k in a.keys:
            ok = b.get(k, pathlib.Path(a.out) / k)
            print(f"{'got ' if ok else 'none'} {k}")
    elif a.cmd == "list":
        for k in backend(a.dest).list(a.prefix):
            print(k)
    elif a.cmd == "delete":
        b = backend(a.dest)
        for k in a.keys:
            b.delete(k)
            print(f"deleted {k}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
