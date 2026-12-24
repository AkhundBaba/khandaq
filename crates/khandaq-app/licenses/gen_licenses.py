"""Builds the third-party licence notices from cargo-about.

Run from anywhere after changing dependencies (needs `cargo install cargo-about --features cli`):

    python -I crates/khandaq-app/licenses/gen_licenses.py

It runs `cargo about generate --frozen --fail` with the repository's
about.toml (the licence policy and the shipped targets), which fails when a
dependency's licence is not accepted, and writes two files from its output:

- packaging/common/THIRD-PARTY-NOTICES.txt, shipped with every package;
- crates/khandaq-app/ui/licenses/third-party.json, the About screen's list.

Data and fonts that are not Rust crates (bundled fonts, the LOLRMM and Echap
catalogues, downloaded YARA rule packs) are added from files in this
repository. Both outputs are committed so builds do not run this; the CI
`notices` job reruns it and fails when they are stale, and the
`licence_list_is_current` test in src/locale.rs fails when a dependency is
missing from the JSON.

--about FILE uses an existing `cargo about generate --format json` output
instead of running cargo-about.
"""

import json
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
JSON_OUT = ROOT / "crates/khandaq-app/ui/licenses/third-party.json"
TXT_OUT = ROOT / "packaging/common/THIRD-PARTY-NOTICES.txt"
PRODUCT = {"name": "Al-Khandaq", "license": "GPL-3.0-only", "copyright": "© 2026 Akhund Baba"}


def cargo_about():
    # --frozen: no network, so licence texts come from the crate sources and
    # the SPDX list only and the output is the same on every machine.
    subprocess.run(["cargo", "fetch", "--locked", "-q"], cwd=ROOT, check=True)
    out = subprocess.run(
        ["cargo", "about", "generate", "--frozen", "--fail", "-c", "about.toml", "--format", "json"],
        cwd=ROOT, check=True, capture_output=True, text=True, encoding="utf-8",
    ).stdout
    return json.loads(out)


def other():
    data = ROOT / "crates/khandaq-remote/data"
    ofl = (ROOT / "crates/khandaq-app/ui/fonts/OFL.txt").read_text(encoding="utf-8").strip()
    return [
        {"name": "Mona Sans", "kind": "font", "license": "OFL-1.1",
         "notice": "Copyright 2022 The Mona Sans Project Authors (https://github.com/github/mona-sans), with Reserved Font Name \"Mona\".", "text": ofl},
        {"name": "Noto Sans Arabic", "kind": "font", "license": "OFL-1.1",
         "notice": "Copyright 2022 The Noto Project Authors (https://github.com/notofonts/arabic).", "text": ofl},
        # Inter and Noto Naskh Arabic ship in the fleet console only.
        {"name": "Inter", "kind": "font", "license": "OFL-1.1",
         "notice": "Copyright 2016 The Inter Project Authors (https://github.com/rsms/inter).", "text": ofl},
        {"name": "JetBrains Mono", "kind": "font", "license": "OFL-1.1",
         "notice": "Copyright 2020 The JetBrains Mono Project Authors (https://github.com/JetBrains/JetBrainsMono).", "text": ofl},
        {"name": "Noto Naskh Arabic", "kind": "font", "license": "OFL-1.1",
         "notice": "Copyright 2022 The Noto Project Authors (https://github.com/notofonts/arabic).", "text": ofl},
        {"name": "LOLRMM", "kind": "data", "license": "Apache-2.0",
         "notice": "Remote-access tool catalogue generated from LOLRMM (https://lolrmm.io), "
                   "Copyright the LOLRMM authors. Modified: trimmed to detection fields.",
         "text": (data / "LICENSE-LOLRMM.txt").read_text(encoding="utf-8").strip()},
        {"name": "Echap stalkerware-indicators", "kind": "data", "license": "CC-BY-4.0",
         "notice": "C2 domains derived from https://github.com/AssoEchap/stalkerware-indicators, "
                   "licensed CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/). Modified: stalkerware entries only.",
         "text": ""},
        {"name": "YARA Forge rule packs", "kind": "rules", "license": "per rule (DRL-1.1, MIT, ...)",
         "notice": "Rule packs are downloaded on request from YARA Forge (https://yarahq.github.io), "
                   "which bundles rules from many repositories. Each detection names its rule, author, "
                   "source and licence. Rules from signature-base (https://github.com/Neo23x0/signature-base) "
                   "are Copyright Florian Roth / Nextron Systems under the Detection Rule License 1.1 "
                   "(https://github.com/Neo23x0/signature-base/blob/master/LICENSE), which requires this credit.",
         "text": ""},
        # The bundled starter rules (crates/khandaq-av/rules/) are Akhund
        # Baba's own and fall under the product licence, so they are not
        # listed here.
    ]


def text_of(lic):
    # One line ending style everywhere, whatever the crate shipped.
    return lic["text"].replace("\r\n", "\n").strip()


def build(about):
    # Distinct licence texts, each with the crates that use it.
    texts, text_index, uses = [], {}, {}
    for lic in about["licenses"]:
        key = (lic["id"], text_of(lic))
        if key not in text_index:
            text_index[key] = len(texts)
            texts.append({"file": lic["id"], "name": lic["name"], "text": key[1]})
        for u in lic["used_by"]:
            uses.setdefault(u["crate"]["id"], set()).add(text_index[key])
    packages = []
    for c in about["crates"]:
        p = c["package"]
        packages.append({
            "name": p["name"],
            "version": p["version"],
            "license": p.get("license") or "see file",
            "repository": p.get("repository") or p.get("homepage") or "",
            "texts": sorted(uses.get(p["id"], ())),
        })
    packages.sort(key=lambda p: (p["name"], p["version"]))
    return packages, texts


def notices_txt(packages, texts, others):
    rule = "=" * 78
    users = {i: [] for i in range(len(texts))}
    for p in packages:
        for i in p["texts"]:
            users[i].append(f"{p['name']} {p['version']}")
    out = [
        "THIRD-PARTY SOFTWARE NOTICES",
        "",
        f"{PRODUCT['name']} {PRODUCT['copyright']}. {PRODUCT['name']} itself is GPL-3.0-only (see LICENSE.txt).",
        "It includes the open-source components below, each under its own licence.",
        "Generated by cargo-about (about.toml) and crates/khandaq-app/licenses/gen_licenses.py.",
        "",
        f"Rust crates ({len(packages)}):",
        "",
    ]
    out += [f"  {p['name']} {p['version']}  ({p['license']})" for p in packages]
    out += ["", "Other components:", ""]
    out += [f"  {o['name']}  ({o['license']})" for o in others]
    for i, t in enumerate(texts):
        out += ["", rule, f"{t['name']} ({t['file']})", "", "Used by: " + ", ".join(users[i]), rule, "", t["text"]]
    for o in others:
        out += ["", rule, f"{o['name']} ({o['license']})", rule, "", o["notice"]]
        if o["text"]:
            out += ["", o["text"]]
    return "\n".join(out) + "\n"


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "--about":
        about = json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8"))
    else:
        about = cargo_about()
    packages, texts = build(about)
    others = other()
    doc = {
        "generator": "cargo-about (about.toml) via crates/khandaq-app/licenses/gen_licenses.py",
        "product": PRODUCT,
        "packages": packages,
        "texts": [{"file": t["file"], "text": t["text"]} for t in texts],
        "other": others,
    }
    JSON_OUT.parent.mkdir(parents=True, exist_ok=True)
    with open(JSON_OUT, "w", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(doc, ensure_ascii=False, indent=0) + "\n")
    with open(TXT_OUT, "w", encoding="utf-8", newline="\n") as f:
        f.write(notices_txt(packages, texts, others))
    print(f"{len(packages)} packages, {len(texts)} licence texts -> {JSON_OUT.name}, {TXT_OUT.name}")


if __name__ == "__main__":
    main()
