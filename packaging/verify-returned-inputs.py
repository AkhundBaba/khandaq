#!/usr/bin/env python3
"""Validate returned offline inputs against a frozen Actions build.

This checks bytes and provenance. The packaging job must additionally verify
release-file signatures with the committed key and Windows certificate pins.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import tarfile

PROGRAMS = ['khandaq-agent', 'khandaq-scan-worker', 'khandaq', 'khandaq-tray', 'khandaq-app']


def extract(archive, destination):
    with tarfile.open(archive) as source:
        members = source.getmembers()
        for member in members:
            if (member.name.startswith('/') or '..' in Path(member.name).parts
                    or '\\' in member.name or ':' in member.name
                    or not (member.isfile() or member.isdir())):
                raise ValueError('unsupported archive path: ' + member.name)
        if hasattr(tarfile, 'data_filter'):
            source.extractall(destination, filter='data')
        else:
            source.extractall(destination)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def checked_manifest(folder, names):
    manifest = folder / 'khandaq-binaries.sha256'
    records = {}
    for line in manifest.read_text().splitlines():
        match = re.fullmatch(r'([a-f0-9]{64})  ([A-Za-z0-9_.-]+)', line)
        if not match or match[2] in records:
            raise ValueError('malformed or duplicate binary manifest entry')
        records[match[2]] = match[1]
    if set(records) != set(names):
        raise ValueError('binary manifest must name exactly the shipped programs')
    for name, want in records.items():
        if digest(folder / name) != want:
            raise ValueError('binary hash mismatch: ' + name)
    if not (folder / 'khandaq-binaries.sha256.sig').is_file():
        raise ValueError('missing offline signature')


def prepare(original, returned, output, platform, version, commit, original_sha256):
    if digest(original) != original_sha256:
        raise ValueError('original build archive differs from the sealed owner handoff')
    if output.exists():
        raise ValueError('use a new output directory')
    output.mkdir(parents=True)
    extract(original, output / 'original')
    extract(returned, output / 'returned')
    descriptor = json.loads((output / 'returned/RETURNED.json').read_text())
    if (descriptor['version'], descriptor['commit']) != (version, commit):
        raise ValueError('returned source revision or version differs')
    base = output / 'original'
    kit = base / f'linux-{version}-stage1' if platform == 'linux' else base
    metadata = json.loads((kit / 'kit.json').read_text())
    if (metadata['version'], metadata['commit'], metadata['stage']) != (version, commit, 1):
        raise ValueError('Actions build source revision or version differs')
    for name, want in metadata['files'].items():
        if name.startswith('/') or '..' in Path(name).parts or '\\' in name or ':' in name:
            raise ValueError('unsafe kit file name')
        if digest(kit / name) != want:
            raise ValueError('Actions input hash mismatch: ' + name)
    names = [name + ('.exe' if platform == 'windows' else '') for name in PROGRAMS]
    signed = output / 'returned' / platform
    if platform == 'linux':
        import shutil
        binary = base / 'bin'
        if (signed / 'khandaq-binaries.sha256').read_bytes() != (binary / 'khandaq-binaries.sha256').read_bytes():
            raise ValueError('offline Linux manifest differs from the original build')
        shutil.copy2(signed / 'khandaq-binaries.sha256.sig', binary)
        # The root agent's self-integrity list excludes the separately
        # installed user desktop app. The complete original archive hash above
        # covers that app as well as all agent programs and signing-kit files.
        checked_manifest(binary, [name for name in names if name != 'khandaq-app'])
        if not (binary / 'khandaq-app').is_file():
            raise ValueError('missing separately packaged Linux desktop app')
    else:
        if set(metadata['programs']) != set(names):
            raise ValueError('unexpected original Windows programs')
        checked_manifest(signed, names)
    print(f'{platform}: verified version {version}, commit {commit}, exact program hashes; cryptographic verification required next')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--original', type=Path, required=True)
    p.add_argument('--original-sha256', required=True)
    p.add_argument('--returned', type=Path, required=True)
    p.add_argument('--out', type=Path, required=True)
    p.add_argument('--platform', choices=['linux', 'windows'], required=True)
    p.add_argument('--version', required=True)
    p.add_argument('--commit', required=True)
    args = p.parse_args()
    if not re.fullmatch(r'[0-9a-f]{40}', args.commit):
        p.error('commit must be a full Git SHA')
    if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', args.version):
        p.error('version must be a release version')
    if not re.fullmatch(r'[0-9a-f]{64}', args.original_sha256):
        p.error('original-sha256 must be the sealed build archive hash')
    prepare(args.original, args.returned, args.out, args.platform, args.version, args.commit, args.original_sha256)


if __name__ == '__main__':
    main()
