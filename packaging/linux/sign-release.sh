#!/usr/bin/env bash
# The owner's OFFLINE signing step of a Linux release (docs/release-runbook.md,
# "Linux release from a local build"). Runs on the offline signing machine:
# Git Bash on Windows, macOS or Linux, with bash, python3 (or py -3), gpg and
# khandaq-publish (on PATH or in $KHANDAQ_PUBLISH). No network is used.
#
# Two short sessions, because signatures nest: the .deb carries the signed
# list of its own programs (khandaq-binaries.sha256), and SHA256SUMS, the
# apt/yum indexes and the update manifest then sign the finished .deb.
#
#   stage 1   bash sign-release.sh stage1 --kit <stage1 kit> --files-key <release-files.key>
#             writes <kit>/khandaq-binaries.sha256.sig -> return the kit folder
#
#   stage 2   bash sign-release.sh stage2 --kit <stage2 kit> --out <new folder> \
#                 --files-key <release-files.key> --release-key <update-release.key> \
#                 --timestamp-key <update-timestamp.key> --archive-key <uid, e-mail or fingerprint> \
#                 --sequence <above the live one> [--generate-archive-key] [--archive-fpr <fingerprint>]
#             signs SHA256SUMS-linux.txt (release-file key), the apt and yum
#             indexes (OpenPGP archive key; --generate-archive-key makes it the
#             first time), a new channel manifest that keeps every artifact of
#             the live one (the Mac packages) and adds the Linux .deb (release
#             key), and its first timestamp (timestamp key). Then it verifies
#             everything against the public keys in the kit, which are the
#             repository's committed production keys. Result: <out>/upload,
#             the exact tree to upload (bucket layout), and <out>/signed.json.
#
# Re-running stage 2 needs a new --out; signing again is harmless (a fresh
# timestamp sequence), but the same manifest --sequence must not be uploaded
# twice with different contents.
set -euo pipefail

die() { echo "sign-release.sh: $*" >&2; exit 1; }
step() { printf '\n==> %s\n' "$*"; }

STAGE=${1:-}
[ $# -gt 0 ] && shift
KIT= OUT= FILES_KEY= RELEASE_KEY= TIMESTAMP_KEY= ARCHIVE_KEY= ARCHIVE_FPR= SEQUENCE= GEN_ARCHIVE=0
while [ $# -gt 0 ]; do
    case $1 in
        --kit) KIT=$2; shift 2 ;;
        --out) OUT=$2; shift 2 ;;
        --files-key) FILES_KEY=$2; shift 2 ;;
        --release-key) RELEASE_KEY=$2; shift 2 ;;
        --timestamp-key) TIMESTAMP_KEY=$2; shift 2 ;;
        --archive-key) ARCHIVE_KEY=$2; shift 2 ;;
        --archive-fpr) ARCHIVE_FPR=$(printf '%s' "$2" | tr -d ' ' | tr 'a-f' 'A-F'); shift 2 ;;
        --sequence) SEQUENCE=$2; shift 2 ;;
        --generate-archive-key) GEN_ARCHIVE=1; shift ;;
        -h|--help) sed -n '2,30p' "$0"; exit 0 ;;
        *) die "unknown option $1" ;;
    esac
done
case $STAGE in stage1|stage2) ;; *) die "first argument: stage1 or stage2 (see --help)" ;; esac
[ -d "$KIT" ] || die "--kit: no such folder: $KIT"
KIT=$(cd "$KIT" && pwd)
[ -f "$FILES_KEY" ] || die "--files-key: no such file: $FILES_KEY"

PUBLISH=${KHANDAQ_PUBLISH:-$(command -v khandaq-publish || command -v khandaq-publish.exe || true)}
[ -n "$PUBLISH" ] && [ -x "$PUBLISH" ] || die "khandaq-publish not found: put it on PATH or set KHANDAQ_PUBLISH"
PY=()
for c in python3 python "py -3"; do
    # shellcheck disable=SC2086
    if $c -c 'import sys; sys.exit(sys.version_info < (3, 8))' 2>/dev/null; then read -r -a PY <<<"$c"; break; fi
done
[ ${#PY[@]} -gt 0 ] || die "python 3.8+ not found"
sha256() { if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }
# tr: Windows Python ends lines with CRLF, which Git Bash keeps in $(...).
json() { "${PY[@]}" -c "import json,sys; d=json.load(open(sys.argv[1], encoding='utf-8')); print(eval(sys.argv[2], {'d': d}))" "$1" "$2" | tr -d '\r'; }
run() { "$@" || die "failed: $*"; }

step "check the kit against kit.json"
[ "$(json "$KIT/kit.json" 'd["stage"]')" = "${STAGE#stage}" ] || die "$KIT is not a $STAGE kit"
VERSION=$(json "$KIT/kit.json" 'd["version"]')
echo "Al-Khandaq $VERSION for Linux, commit $(json "$KIT/kit.json" 'd["commit"]')"
"${PY[@]}" - "$KIT" <<'PY' || die "the kit is incomplete or was changed after it was made"
import hashlib, json, pathlib, sys
kit = pathlib.Path(sys.argv[1])
want = json.loads((kit / "kit.json").read_text(encoding="utf-8"))["files"]
bad = []
for rel, sha in sorted(want.items()):
    p = kit / rel
    if not p.is_file():
        bad.append(f"missing {rel}")
        continue
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    if h.hexdigest() != sha:
        bad.append(f"changed {rel}")
for b in bad:
    print(b, file=sys.stderr)
print(f"{len(want) - len(bad)} of {len(want)} files match")
sys.exit(1 if bad else 0)
PY
KEYS=$KIT/keys

if [ "$STAGE" = stage1 ]; then
    step "sign khandaq-binaries.sha256 (release-file key)"
    cat "$KIT/khandaq-binaries.sha256"
    [ ! -e "$KIT/khandaq-binaries.sha256.sig" ] || die "$KIT/khandaq-binaries.sha256.sig exists already (delete it to sign again)"
    run "$PUBLISH" sign-files --key "$FILES_KEY" "$KIT/khandaq-binaries.sha256"
    step "verify against the committed release-file public key"
    run "$PUBLISH" verify-files --keys "$KEYS/release-files.pub" "$KIT/khandaq-binaries.sha256"
    printf '\nStage 1 done. Return this file to the packaging machine:\n  %s\n' "$KIT/khandaq-binaries.sha256.sig"
    exit 0
fi

# --- stage 2 -------------------------------------------------------------------
for v in OUT RELEASE_KEY TIMESTAMP_KEY ARCHIVE_KEY SEQUENCE; do [ -n "${!v}" ] || die "stage2 needs --$(echo "$v" | tr 'A-Z_' 'a-z-')"; done
[ -f "$RELEASE_KEY" ] || die "--release-key: no such file: $RELEASE_KEY"
[ -f "$TIMESTAMP_KEY" ] || die "--timestamp-key: no such file: $TIMESTAMP_KEY"
case $SEQUENCE in ''|*[!0-9]*) die "--sequence must be a number" ;; esac
CHANNEL=$(json "$KIT/kit.json" 'd["channel"]')
LIVE=$KIT/live/$CHANNEL
LIVE_SEQ=$(json "$LIVE/manifest.json" 'd["sequence"]')
[ "$SEQUENCE" -gt "$LIVE_SEQ" ] || die "--sequence $SEQUENCE must be above the live $CHANNEL sequence $LIVE_SEQ"
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
[ -z "$(ls -A "$OUT")" ] || die "$OUT is not empty"
command -v gpg >/dev/null || die "gpg not found (Git for Windows has one in /usr/bin)"

step "the live $CHANNEL manifest (sequence $LIVE_SEQ) and its packages"
# Verified as an agent would: its signature and timestamp against the committed
# keys, and every package it lists (the Mac .pkg files in the kit).
mkdir -p "$OUT/live"
cp -R "$LIVE" "$OUT/live/$CHANNEL"
"${PY[@]}" - "$LIVE/manifest.json" "$KIT/mac" "$OUT/live/$CHANNEL" <<'PY' || die "the kit's Mac packages do not match the live manifest"
import json, pathlib, shutil, sys
m = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
src, dest = pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3])
for a in m["artifacts"]:
    name = a["path"].rsplit("/", 1)[-1]
    (dest / a["path"]).parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(src / name, dest / a["path"])
    print(f"{a['platform']} {a['package']}: {a['path']}")
PY
run "$PUBLISH" verify --kind release --dir "$OUT/live/$CHANNEL" --channel "$CHANNEL" \
    --keys "$KEYS/release.pub" --timestamp-keys "$KEYS/timestamp.pub" --recovery-keys "$KEYS/recovery.pub"

REL=$OUT/upload/releases/$VERSION
mkdir -p "$REL"
cp "$KIT/releases/$VERSION/"* "$REL/"
step "SHA256SUMS-linux.txt (release-file key)"
(cd "$REL" && "${PY[@]}" - <<'PY') || die "SHA256SUMS-linux.txt does not match the files"
import hashlib, pathlib
for line in pathlib.Path("SHA256SUMS-linux.txt").read_text(encoding="ascii").splitlines():
    sha, name = line.split("  ", 1)
    assert hashlib.sha256(pathlib.Path(name).read_bytes()).hexdigest() == sha, name
    print(f"OK {name}")
PY
run "$PUBLISH" sign-files --key "$FILES_KEY" "$REL/SHA256SUMS-linux.txt"
run "$PUBLISH" verify-files --keys "$KEYS/release-files.pub" "$REL/SHA256SUMS-linux.txt"
cp "$KEYS/release-files.pub" "$OUT/release-files.pub"

step "OpenPGP archive key"
if ! gpg --batch --list-secret-keys "$ARCHIVE_KEY" >/dev/null 2>&1; then
    [ "$GEN_ARCHIVE" = 1 ] || die "no secret key $ARCHIVE_KEY in ${GNUPGHOME:-the default keyring}: set GNUPGHOME, or add --generate-archive-key the first time"
    case $ARCHIVE_KEY in *@*) ;; *) die "--generate-archive-key needs --archive-key as a user id with an e-mail, e.g. 'Al-Khandaq archive key <archive@akhundbaba.af>'" ;; esac
    echo "Generating $ARCHIVE_KEY (ed25519, signing only, expires in 3 years) in ${GNUPGHOME:-the default keyring}."
    echo "gpg asks for a passphrase. Back up GNUPGHOME like the other offline keys."
    run gpg --quick-gen-key "$ARCHIVE_KEY" ed25519 sign 3y
fi
FPR=$(gpg --batch --with-colons --fingerprint "$ARCHIVE_KEY" | awk -F: '/^fpr/{print $10; exit}')
[ -n "$FPR" ] || die "could not read the fingerprint of $ARCHIVE_KEY"
[ "$(gpg --batch --with-colons --list-secret-keys "$FPR" | grep -c '^sec')" = 1 ] || die "$ARCHIVE_KEY matches more than one secret key: give its fingerprint"
[ -z "$ARCHIVE_FPR" ] || [ "$ARCHIVE_FPR" = "$FPR" ] || die "the archive key is $FPR, not the expected --archive-fpr $ARCHIVE_FPR"
echo "archive key $FPR"

step "sign the apt and yum indexes"
cp -R "$KIT/repo/." "$OUT/upload/"
G=(gpg --batch --yes --local-user "$FPR" --digest-algo SHA512)
APT_REL=$OUT/upload/apt/dists/$CHANNEL/Release
[ -f "$APT_REL" ] || die "the kit has no apt/dists/$CHANNEL/Release"
run "${G[@]}" --clearsign -o "${APT_REL%Release}InRelease" "$APT_REL"
run "${G[@]}" --armor --detach-sign -o "$APT_REL.gpg" "$APT_REL"
REPOMD=$OUT/upload/yum/repodata/repomd.xml
[ ! -f "$REPOMD" ] || run "${G[@]}" --armor --detach-sign -o "$REPOMD.asc" "$REPOMD"
mkdir -p "$OUT/upload/keys"
run gpg --batch --yes --armor --output "$OUT/upload/keys/khandaq-archive-keyring.asc" --export "$FPR"
run gpg --batch --yes --output "$OUT/upload/keys/khandaq-archive-keyring.gpg" --export "$FPR"
cp "$KEYS/release-files.pub" "$OUT/upload/keys/release-files.pub"
# Check with the exported public key alone, as apt and dnf will.
VK=$(mktemp -d)
trap 'rm -rf "$VK"' EXIT
GV=(gpg --batch --homedir "$VK" --no-default-keyring --keyring "$VK/archive.gpg" --trust-model always)
run "${GV[@]}" --import "$OUT/upload/keys/khandaq-archive-keyring.gpg"
run "${GV[@]}" --verify "${APT_REL%Release}InRelease"
run "${GV[@]}" --verify "$APT_REL.gpg" "$APT_REL"
[ ! -f "$REPOMD" ] || run "${GV[@]}" --verify "$REPOMD.asc" "$REPOMD"
# The apt indexes name the .deb files in the release folder, byte for byte.
"${PY[@]}" - "$OUT/upload" "$CHANNEL" "$REL" <<'PY' || die "the apt index does not match the packages"
import hashlib, pathlib, sys
up, ch, rel = pathlib.Path(sys.argv[1]), sys.argv[2], pathlib.Path(sys.argv[3])
dists = up / "apt" / "dists" / ch
release = (dists / "Release").read_text(encoding="utf-8")
sums = {}
section = None
for line in release.splitlines():
    if not line.startswith(" "):
        section = line.split(":", 1)[0]
        continue
    if section == "SHA256":
        sha, size, name = line.split()
        sums[name] = (sha, int(size))
for name, (sha, size) in sums.items():
    data = (dists / name).read_bytes()
    assert len(data) == size and hashlib.sha256(data).hexdigest() == sha, f"Release: {name}"
packages = (dists / "main" / "binary-amd64" / "Packages").read_text(encoding="utf-8")
for block in packages.strip().split("\n\n"):
    f = dict(l.split(": ", 1) for l in block.splitlines() if ": " in l and not l.startswith(" "))
    data = (up / "apt" / f["Filename"]).read_bytes()
    assert hashlib.sha256(data).hexdigest() == f["SHA256"], f["Filename"]
    twin = rel / pathlib.Path(f["Filename"]).name
    assert twin.read_bytes() == data, f"{f['Filename']} differs from the release folder"
    print(f"OK apt {f['Filename']}")
PY

step "update manifest ($CHANNEL, sequence $SEQUENCE): the live packages plus Linux"
MIN_VERSION=$(json "$LIVE/manifest.json" 'd.get("min_version") or ""')
NOTES=$(json "$KIT/kit.json" 'd["notes"]')
"${PY[@]}" - "$LIVE/manifest.json" "$KIT/kit.json" >"$OUT/packages.txt" <<'PY' || die "cannot list the manifest's packages"
import json, pathlib, sys
live = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
kit = json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8"))
assert live["version"] == kit["version"], f"the live manifest is for {live['version']}, the kit for {kit['version']}"
for a in live["artifacts"]:
    assert "version" not in a, "the live manifest lists a previous release; extend this script for it"
    assert a["path"].startswith(kit["version"] + "/")
    subject = a.get("authenticode_subject")
    print(f"{a['platform']}:{a['package']}:{a['path']}" + (f":{subject}" if subject else ""))
for p in kit["packages"]:
    print(f"{p['platform']}:{p['package']}:../../upload/releases/{kit['version']}/{p['file']}")
PY
PKGS=()
while IFS= read -r line; do PKGS+=("${line%$'\r'}"); done <"$OUT/packages.txt"   # bash 3.2 (macOS): no mapfile
rm "$OUT/packages.txt"
ARGS=(release --key "$RELEASE_KEY" --channel "$CHANNEL" --sequence "$SEQUENCE" --version "$VERSION" --out "$OUT/channel")
[ -z "$MIN_VERSION" ] || ARGS+=(--min-version "$MIN_VERSION")
ARGS+=(--notes "$NOTES")
for p in "${PKGS[@]}"; do ARGS+=(--package "$p"); done
# Relative paths (no drive letters for khandaq-publish to split), from the live folder.
(cd "$OUT/live/$CHANNEL" && run "$PUBLISH" "${ARGS[@]}")
step "first timestamp for sequence $SEQUENCE (timestamp key)"
# The daily Worker only refreshes a timestamp that names the manifest on the
# bucket, so the new manifest goes up with its own.
run "$PUBLISH" timestamp --kind release --dir "$OUT/channel/$CHANNEL" --key "$TIMESTAMP_KEY"

step "verify the new channel as an agent would (committed production keys)"
run "$PUBLISH" verify --kind release --dir "$OUT/channel/$CHANNEL" --channel "$CHANNEL" \
    --keys "$KEYS/release.pub" --timestamp-keys "$KEYS/timestamp.pub" --recovery-keys "$KEYS/recovery.pub"
"${PY[@]}" - "$LIVE/manifest.json" "$OUT/channel/$CHANNEL/manifest.json" "$SEQUENCE" <<'PY' || die "the new manifest does not keep the live artifacts"
import json, pathlib, sys
old = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
new = json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8"))
assert new["sequence"] == int(sys.argv[3]) and new["channel"] == old["channel"] and new["version"] == old["version"]
key = lambda a: (a["platform"], a["package"])
newa = {key(a): a for a in new["artifacts"]}
for a in old["artifacts"]:
    assert newa.get(key(a)) == a, f"{key(a)} changed: {newa.get(key(a))} != {a}"
    print(f"kept   {a['platform']} {a['package']} {a['path']}")
for k, a in newa.items():
    if k not in {key(o) for o in old["artifacts"]}:
        print(f"added  {a['platform']} {a['package']} {a['path']} ({a['size']} bytes)")
print(f"sequence {new['sequence']}, rollout {new['rollout']['percent']} %, expires {new['expires_at']}")
PY

step "the upload tree"
# Everything the channel references that is not on the bucket yet: the new
# packages and the four signed files. The live packages are already there.
"${PY[@]}" - "$OUT" "$CHANNEL" "$LIVE/manifest.json" <<'PY'
import json, pathlib, shutil, sys
out, ch = pathlib.Path(sys.argv[1]), sys.argv[2]
live = {a["path"] for a in json.loads(pathlib.Path(sys.argv[3]).read_text(encoding="utf-8"))["artifacts"]}
src = out / "channel" / ch
for p in sorted(src.rglob("*")):
    rel = p.relative_to(src).as_posix()
    if p.is_file() and rel not in live:
        dest = out / "upload" / ch / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(p, dest)
PY
SIGNED_AT=$(date -u +%Y-%m-%dT%H:%M:%SZ)
"${PY[@]}" - "$OUT" "$VERSION" "$CHANNEL" "$SEQUENCE" "$FPR" "$SIGNED_AT" <<'PY'
import hashlib, json, pathlib, sys
out, version, ch, seq, fpr, at = sys.argv[1:]
up = pathlib.Path(out) / "upload"
files = {p.relative_to(up).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(up.rglob("*")) if p.is_file()}
json.dump({"version": version, "channel": ch, "sequence": int(seq), "archive_key_fingerprint": fpr,
           "signed_at": at, "files": files}, open(pathlib.Path(out) / "signed.json", "w", encoding="utf-8"), indent=2)
for rel in files:
    print(f"  {rel}")
PY
echo "$FPR" >"$OUT/archive-key-fingerprint.txt"
cat <<EOF

Stage 2 done ($SIGNED_AT). Carry this folder to the online machine:
  $OUT
Archive key fingerprint (also in archive-key-fingerprint.txt): $FPR
Upload it today, before the daily timestamp run at 03:00 UTC.
EOF
