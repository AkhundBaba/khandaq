#!/usr/bin/env python3
"""Writes one CycloneDX 1.5 SBOM for an Al-Khandaq package.

    python3 packaging/sbom.py --target x86_64-pc-windows-msvc --version 1.0.0 \
        --out dist/AlKhandaq-1.0.0-windows-x64.cdx.json khandaq-agent khandaq-cli ...

cargo-cyclonedx writes one SBOM per workspace member next to its Cargo.toml.
This runs it once for the target, merges the SBOMs of the crates that ship in
the package under an "Al-Khandaq" application component, rewrites local
paths in bom-refs to workspace-relative ones (so the SBOM does not depend on
the build machine) and deletes the per-crate files again.
SOURCE_DATE_EPOCH, when set, fixes the timestamp.
"""
import argparse
import json
import os
import pathlib
import subprocess
import sys
import urllib.parse

ROOT = pathlib.Path(__file__).resolve().parent.parent
TMPNAME = "khandaq-sbom-tmp"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", required=True)
    ap.add_argument("--version", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("crates", nargs="+")
    args = ap.parse_args()

    cmd = ["cargo", "cyclonedx", "-q", "--format", "json", "--spec-version", "1.5",
           "--target", args.target, "--no-build-deps", "--override-filename", TMPNAME]
    subprocess.run(cmd, cwd=ROOT, check=True)
    generated = list(ROOT.glob(f"crates/*/{TMPNAME}.json"))
    try:
        boms = {}
        for crate in args.crates:
            path = ROOT / "crates" / crate / f"{TMPNAME}.json"
            if not path.exists():
                sys.exit(f"cargo-cyclonedx wrote no SBOM for {crate}")
            boms[crate] = json.loads(path.read_text(encoding="utf-8"))
    finally:
        for p in generated:
            p.unlink()

    # path+file:///C:/.../repo/crates/x#0.1.0 -> path+file:///build/crates/x#0.1.0
    prefixes = {ROOT.as_uri(), "file://" + urllib.parse.quote(ROOT.as_posix())}
    if os.name == "nt":
        prefixes.add("file:///" + urllib.parse.quote(ROOT.as_posix(), safe="/:"))

    def scrub(value):
        if isinstance(value, str):
            for p in prefixes:
                value = value.replace(p, "file:///build")
            return value
        if isinstance(value, list):
            return [scrub(v) for v in value]
        if isinstance(value, dict):
            return {k: scrub(v) for k, v in value.items()}
        return value

    components, deps, shipped, timestamp = {}, {}, [], None
    for bom in boms.values():
        bom = scrub(bom)
        timestamp = bom["metadata"].get("timestamp", timestamp)
        top = bom["metadata"]["component"]
        top = {k: v for k, v in top.items() if k != "components"}
        top["type"] = "application"
        shipped.append(top["bom-ref"])
        components.setdefault(top["bom-ref"], top)
        for c in bom.get("components", []):
            components.setdefault(c["bom-ref"], c)
        for d in bom.get("dependencies", []):
            deps.setdefault(d["ref"], set()).update(d.get("dependsOn", []))

    product_ref = f"al-khandaq@{args.version}"
    deps[product_ref] = set(shipped)
    merged = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": [{"vendor": "CycloneDX", "name": "cargo-cyclonedx"}],
            "component": {
                "type": "application",
                "bom-ref": product_ref,
                "name": "Al-Khandaq",
                "version": args.version,
                "supplier": {"name": "Akhund Baba", "url": ["https://akhundbaba.af"]},
                "licenses": [{"expression": " AND ".join(sorted({"AGPL-3.0-only" if c == "khandaq-fleet" else "GPL-3.0-only" for c in args.crates}))}],
                "properties": [{"name": "khandaq:target", "value": args.target}],
            },
        },
        "components": sorted(components.values(), key=lambda c: c["bom-ref"]),
        "dependencies": [{"ref": r, "dependsOn": sorted(d)} for r, d in sorted(deps.items())],
    }
    out = pathlib.Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(merged, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"{out}: {len(components)} components")


if __name__ == "__main__":
    main()
