#!/usr/bin/env bash
# Checks a published Linux release from the PUBLIC download URL, in a fresh
# folder, as users and agents see it (docs/release-runbook.md). Downloads only.
#
#   bash packaging/linux/check-public-release.sh --version 1.0.2 --sequence 4 \
#       --archive-fpr <40 hex> [--channel stable] [--base https://downloads.al-khandaq.com/al-khandaq] [--keep DIR]
#
# Needs bash, curl, gpg, python3 and khandaq-publish (PATH or $KHANDAQ_PUBLISH).
# Public keys: the repository's committed production keys.
set -euo pipefail

die() { echo "check-public-release.sh: FAILED: $*" >&2; exit 1; }
step() { printf '\n==> %s\n' "$*"; }
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
BASE=https://downloads.al-khandaq.com/al-khandaq CHANNEL=stable VERSION= SEQUENCE= FPR= KEEP=
while [ $# -gt 0 ]; do
    case $1 in
        --base) BASE=${2%/}; shift 2 ;;
        --channel) CHANNEL=$2; shift 2 ;;
        --version) VERSION=$2; shift 2 ;;
        --sequence) SEQUENCE=$2; shift 2 ;;
        --archive-fpr) FPR=$(printf '%s' "$2" | tr -d ' ' | tr 'a-f' 'A-F'); shift 2 ;;
        --keep) KEEP=$2; shift 2 ;;
        -h|--help) sed -n '2,10p' "$0"; exit 0 ;;
        *) die "unknown option $1" ;;
    esac
done
[ -n "$VERSION" ] && [ -n "$SEQUENCE" ] && [ -n "$FPR" ] || die "--version, --sequence and --archive-fpr are required"
PUBLISH=${KHANDAQ_PUBLISH:-$(command -v khandaq-publish || command -v khandaq-publish.exe || true)}
[ -n "$PUBLISH" ] || die "khandaq-publish not found: put it on PATH or set KHANDAQ_PUBLISH"
PY=()
for c in python3 python "py -3"; do
    # shellcheck disable=SC2086
    if $c -c 'import sys; sys.exit(sys.version_info < (3, 8))' 2>/dev/null; then read -r -a PY <<<"$c"; break; fi
done
[ ${#PY[@]} -gt 0 ] || die "python 3.8+ not found"
KEYS=$ROOT/crates/khandaq-update/keys
FILES_PUB=$ROOT/packaging/keys/release-files.pub
if [ -n "$KEEP" ]; then mkdir -p "$KEEP"; D=$(cd "$KEEP" && pwd); [ -z "$(ls -A "$D")" ] || die "$D is not empty"
else D=$(mktemp -d); trap 'rm -rf "$D"' EXIT; fi
get() { mkdir -p "$(dirname "$D/$1")"; curl -fsS --retry 3 -o "$D/$1" "$BASE/$1" || die "download $BASE/$1"; }
echo "checking $BASE in $D"

step "release channel $CHANNEL: every artifact and signature (mirror.py --verify)"
"${PY[@]}" "$ROOT/crates/khandaq-publish/scripts/mirror.py" --base "$BASE" --out "$D/mirror" --channel "$CHANNEL" \
    --no-content --verify "$PUBLISH" --keys "$KEYS" || die "the channel does not verify"
"${PY[@]}" - "$D/mirror/$CHANNEL/manifest.json" "$SEQUENCE" "$VERSION" <<'PY' || die "the channel is not the expected manifest"
import json, sys
m = json.load(open(sys.argv[1], encoding="utf-8"))
assert m["sequence"] == int(sys.argv[2]), f"sequence {m['sequence']}, expected {sys.argv[2]}"
assert m["version"] == sys.argv[3], f"version {m['version']}"
kinds = {(a["platform"], a["package"]) for a in m["artifacts"]}
# deb-desktop: from 1.0.4 (agents with the Linux app update it with the agent).
for want in [("macos-universal", "pkg"), ("macos-universal", "pkg-agent"), ("linux-x86_64", "deb"), ("linux-x86_64", "deb-desktop")]:
    assert want in kinds, f"no {want} artifact"
print("artifacts: " + ", ".join(f"{p} {k}" for p, k in sorted(kinds)))
PY

step "releases/$VERSION: SHA256SUMS-linux.txt, its signature and every file it lists"
R=releases/$VERSION
get "$R/SHA256SUMS-linux.txt"
get "$R/SHA256SUMS-linux.txt.sig"
"$PUBLISH" verify-files --keys "$FILES_PUB" "$D/$R/SHA256SUMS-linux.txt" || die "SHA256SUMS-linux.txt signature"
while read -r _ name; do get "$R/${name%$'\r'}"; done <"$D/$R/SHA256SUMS-linux.txt"
(cd "$D/$R" && "${PY[@]}" - <<'PY') || die "a release file differs from SHA256SUMS-linux.txt"
import hashlib, pathlib
for line in pathlib.Path("SHA256SUMS-linux.txt").read_text(encoding="ascii").splitlines():
    sha, name = line.split("  ", 1)
    assert hashlib.sha256(pathlib.Path(name).read_bytes()).hexdigest() == sha, name
    print(f"OK {name}")
PY
cmp -s "$D/$R/khandaq_${VERSION//-/\~}-1_amd64.deb" "$D/mirror/$CHANNEL/$VERSION/khandaq_${VERSION//-/\~}-1_amd64.deb" \
    || die "the channel's .deb differs from the download"
cmp -s "$D/$R/khandaq-desktop_${VERSION//-/\~}-1_amd64.deb" "$D/mirror/$CHANNEL/$VERSION/khandaq-desktop_${VERSION//-/\~}-1_amd64.deb" \
    || die "the channel's app .deb differs from the download"

step "archive key and apt repository"
get keys/khandaq-archive-keyring.gpg
get keys/khandaq-archive-keyring.asc
get keys/release-files.pub
cmp -s <(tr -d '\r' <"$D/keys/release-files.pub") <(tr -d '\r' <"$FILES_PUB") || die "keys/release-files.pub differs from the committed key"
G=(gpg --batch --homedir "$D/gnupg" --no-default-keyring --keyring "$D/gnupg/archive.gpg" --trust-model always)
mkdir -p "$D/gnupg" && chmod 700 "$D/gnupg"
"${G[@]}" --import "$D/keys/khandaq-archive-keyring.gpg" 2>/dev/null || die "keyring import"
have=$("${G[@]}" --with-colons --fingerprint | awk -F: '/^fpr/{print $10; exit}')
[ "$have" = "$FPR" ] || die "the published archive key is $have, expected $FPR"
[ "$("${G[@]}" --with-colons --list-keys | grep -c '^pub')" = 1 ] || die "the keyring holds more than one key"
echo "archive key $have"
A=apt/dists/$CHANNEL
get "$A/InRelease"; get "$A/Release"; get "$A/Release.gpg"
get "$A/main/binary-amd64/Packages"; get "$A/main/binary-amd64/Packages.gz"; get apt/khandaq.sources
"${G[@]}" --verify "$D/$A/InRelease" 2>/dev/null || die "InRelease signature"
"${G[@]}" --verify "$D/$A/Release.gpg" "$D/$A/Release" 2>/dev/null || die "Release.gpg signature"
echo "InRelease and Release.gpg signed by $FPR"
"${PY[@]}" - "$D" "$CHANNEL" "$VERSION" "$BASE" <<'PY' || die "the apt repository is inconsistent"
import hashlib, pathlib, sys, urllib.request
d, ch, ver, base = pathlib.Path(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
dists = d / "apt" / "dists" / ch
inrel = (dists / "InRelease").read_text(encoding="utf-8")
body = inrel.split("\n\n", 1)[1].split("\n-----BEGIN PGP SIGNATURE-----", 1)[0]
assert body.strip() == (dists / "Release").read_text(encoding="utf-8").strip(), "InRelease and Release differ"
sums, section = {}, None
for line in body.splitlines():
    if not line.startswith(" "):
        section = line.split(":", 1)[0]
    elif section == "SHA256":
        sha, size, name = line.split()
        sums[name] = (sha, int(size))
for name in ("main/binary-amd64/Packages", "main/binary-amd64/Packages.gz"):
    data = (dists / name).read_bytes()
    assert (hashlib.sha256(data).hexdigest(), len(data)) == sums[name], name
for block in (dists / "main/binary-amd64/Packages").read_text(encoding="utf-8").strip().split("\n\n"):
    f = dict(l.split(": ", 1) for l in block.splitlines() if ": " in l and not l.startswith(" "))
    with urllib.request.urlopen(urllib.request.Request(f"{base}/apt/{f['Filename']}", headers={"User-Agent": "khandaq-check/1"}), timeout=300) as r:
        data = r.read()
    assert hashlib.sha256(data).hexdigest() == f["SHA256"] and len(data) == int(f["Size"]), f["Filename"]
    twin = d / "releases" / ver / pathlib.Path(f["Filename"]).name
    assert twin.is_file() and twin.read_bytes() == data, f"{f['Filename']} differs from releases/{ver}"
    print(f"OK apt {f['Package']} {f['Version']} {f['Filename']}")
src = (d / "apt" / "khandaq.sources").read_text(encoding="utf-8")
assert f"URIs: {base}/apt" in src and f"Suites: {ch}" in src, "khandaq.sources"
PY

if curl -fsS -o /dev/null "$BASE/yum/repodata/repomd.xml" 2>/dev/null; then
    step "yum repository"
    get yum/repodata/repomd.xml; get yum/repodata/repomd.xml.asc; get yum/khandaq.repo
    "${G[@]}" --verify "$D/yum/repodata/repomd.xml.asc" "$D/yum/repodata/repomd.xml" 2>/dev/null || die "repomd.xml signature"
    echo "repomd.xml signed by $FPR"
else
    echo
    echo "(no yum repository published)"
fi

case $BASE in http://127.0.0.1*|http://localhost*)
    printf '\nOK (dry run against %s; cache headers not checked)\n' "$BASE"; exit 0 ;;
esac
step "cache headers"
header() { curl -fsSI "$BASE/$1" | tr -d '\r' | awk -F': ' 'tolower($1)=="cache-control"{print $2}'; }
for pair in "$CHANNEL/manifest.json|max-age=60" "$CHANNEL/timestamp.json|max-age=60" "$A/InRelease|max-age=60" \
            "$R/SHA256SUMS-linux.txt|immutable" "$CHANNEL/$VERSION/khandaq_${VERSION//-/\~}-1_amd64.deb|immutable" \
            "keys/khandaq-archive-keyring.gpg|max-age=300"; do
    obj=${pair%%|*} want=${pair#*|}
    cc=$(header "$obj")
    case $cc in *"$want"*) echo "OK $obj: $cc" ;; *) die "$obj Cache-Control is '$cc', expected $want" ;; esac
done

printf '\nOK: %s %s on %s (sequence %s) verifies from %s\n' "$VERSION" Linux "$CHANNEL" "$SEQUENCE" "$BASE"
