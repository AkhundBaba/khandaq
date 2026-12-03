#!/usr/bin/env bash
# Makes the two kits the owner signs offline with sign-release.sh, for a Linux
# release built on this machine (docs/release-runbook.md, "Linux release from
# a local build"). Run on the build machine (Ubuntu or WSL) from the
# repository, with KHANDAQ_RELEASE_BUILD=1 and SOURCE_DATE_EPOCH set as for
# build-linux.sh.
#
#   bash packaging/linux/release-kit.sh stage1 --work DIR [--skip-build]
#       builds the release binaries into DIR/bin and writes DIR/linux-<v>-stage1/
#
#   bash packaging/linux/release-kit.sh stage2 --work DIR --sig <returned khandaq-binaries.sha256.sig> [--rpm]
#       packages exactly DIR/bin with the signature, builds the apt (and with
#       --rpm, yum) repositories, fetches and verifies the live channel and its
#       packages, and writes DIR/linux-<v>-stage2/
#
# Needs what build-linux.sh and repo/build-repos.sh need, plus python3.
set -euo pipefail

die() { echo "release-kit.sh: $*" >&2; exit 1; }
step() { printf '\n==> %s\n' "$*"; }
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
BASE=${KHANDAQ_REPO_URL:-https://downloads.al-khandaq.com/al-khandaq}
CHANNEL=stable
STAGE=${1:-}
[ $# -gt 0 ] && shift
WORK= SIG= RPM=0 SKIP_BUILD=()
while [ $# -gt 0 ]; do
    case $1 in
        --skip-build) SKIP_BUILD=(--skip-build); shift ;;   # stage1: the release binaries are built already
        --work) WORK=$2; shift 2 ;;
        --sig) SIG=$2; shift 2 ;;
        --rpm) RPM=1; shift ;;
        --channel) CHANNEL=$2; shift 2 ;;
        -h|--help) sed -n '2,16p' "$0"; exit 0 ;;
        *) die "unknown option $1" ;;
    esac
done
case $STAGE in stage1|stage2) ;; *) die "first argument: stage1 or stage2" ;; esac
[ -n "$WORK" ] || die "--work is required"
[ "${KHANDAQ_RELEASE_BUILD:-}" = 1 ] || die "set KHANDAQ_RELEASE_BUILD=1"
[ -n "${SOURCE_DATE_EPOCH:-}" ] || die "set SOURCE_DATE_EPOCH (the release commit's time)"
mkdir -p "$WORK"
WORK=$(cd "$WORK" && pwd)
cd "$ROOT"
export PATH=$HOME/.cargo/bin:$PATH
VERSION=$(tr -d '\r' <Cargo.toml | sed -n 's/^version *= *"\(.*\)"/\1/p' | head -n1)
COMMIT=$(git rev-parse HEAD)
[ -z "$(git status --porcelain --untracked-files=no)" ] || die "the checkout has uncommitted changes: build from a commit"
TARGET_DIR=${CARGO_TARGET_DIR:-$HOME/.cache/khandaq-target}
PUBLISH=${KHANDAQ_PUBLISH:-$TARGET_DIR/release/khandaq-publish}

# kit.json for a kit folder: stage, version, commit and every file's SHA-256.
kit_json() {
    python3 - "$@" <<'PY'
import hashlib, json, pathlib, sys
kit, stage, version, commit, extra = pathlib.Path(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.argv[4], json.loads(sys.argv[5])
files = {}
for p in sorted(kit.rglob("*")):
    if p.is_file() and p.name != "kit.json":
        h = hashlib.sha256()
        with p.open("rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        files[p.relative_to(kit).as_posix()] = h.hexdigest()
doc = {"stage": stage, "version": version, "commit": commit, **extra, "files": files}
(kit / "kit.json").write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
print(f"{kit}/kit.json: {len(files)} files")
PY
}

if [ "$STAGE" = stage1 ]; then
    [ ! -e "$WORK/bin" ] || die "$WORK/bin exists: use a new --work folder"
    step "release binaries ($VERSION, $COMMIT)"
    OUT=$WORK bash packaging/build-linux.sh --binaries-only ${SKIP_BUILD[@]+"${SKIP_BUILD[@]}"}
    KIT=$WORK/linux-$VERSION-stage1
    mkdir -p "$KIT/keys"
    cp "$WORK/bin/khandaq-binaries.sha256" "$KIT/"
    tr -d '\r' <packaging/keys/release-files.pub >"$KIT/keys/release-files.pub"
    tr -d '\r' <packaging/linux/sign-release.sh >"$KIT/sign-release.sh"
    for notice in LICENSE.txt SOURCE.txt THIRD-PARTY-NOTICES.txt; do
        cp "packaging/common/$notice" "$KIT/$notice"
    done
    kit_json "$KIT" 1 "$VERSION" "$COMMIT" '{}'
    printf '\nStage 1 kit: %s\n' "$KIT"
    exit 0
fi

# --- stage 2 -------------------------------------------------------------------
BIN=$WORK/bin
[ -f "$BIN/khandaq-binaries.sha256" ] || die "no $BIN/khandaq-binaries.sha256: run stage1 first"
[ -f "$SIG" ] || die "--sig: no such file: $SIG"
KIT=$WORK/linux-$VERSION-stage2
[ ! -e "$KIT" ] || die "$KIT exists: delete it to make the kit again"
if [ -z "${KHANDAQ_PUBLISH:-}" ]; then
    step "khandaq-publish (to check signatures)"
    cargo build --release --locked -q --target-dir "$TARGET_DIR" -p khandaq-publish
fi
step "the returned signature, against the committed release-file key"
cp "$SIG" "$BIN/khandaq-binaries.sha256.sig"
"$PUBLISH" verify-files --keys packaging/keys/release-files.pub "$BIN/khandaq-binaries.sha256"

step "packages from exactly the signed binaries"
PKGS=$WORK/packages
rm -rf "$PKGS"
rpm_flag=(--no-rpm)
[ "$RPM" = 1 ] && rpm_flag=()
OUT=$PKGS bash packaging/build-linux.sh --bin-dir "$BIN" ${rpm_flag[@]+"${rpm_flag[@]}"}
DEB=$PKGS/khandaq_${VERSION//-/\~}-1_amd64.deb
[ -f "$DEB" ] || die "no $DEB"
# The app package goes into the update manifest too (deb-desktop): agents
# with the app installed update both in one apt transaction.
DESKTOP_DEB=$PKGS/khandaq-desktop_${VERSION//-/\~}-1_amd64.deb
[ -f "$DESKTOP_DEB" ] || die "no $DESKTOP_DEB"
# The signature in the .deb must verify where the agent reads it.
X=$(mktemp -d)
dpkg-deb -x "$DEB" "$X"
"$PUBLISH" verify-files --keys packaging/keys/release-files.pub "$X/usr/lib/khandaq/khandaq-binaries.sha256"
rm -rf "$X"

step "apt$([ "$RPM" = 1 ] && echo ' and yum') repositories (unsigned)"
mkdir -p "$KIT/releases/$VERSION" "$KIT/repo" "$WORK/debs" "$WORK/rpms"
rm -f "$WORK/debs/"* "$WORK/rpms/"*
cp "$PKGS"/*.deb "$WORK/debs/"
repo_args=(--out "$KIT/repo" --debs "$WORK/debs" --suite "$CHANNEL" --base-url "$BASE")
if [ "$RPM" = 1 ]; then cp "$PKGS"/*.rpm "$WORK/rpms/"; repo_args+=(--rpms "$WORK/rpms"); fi
bash packaging/linux/repo/build-repos.sh "${repo_args[@]}"
for f in "$PKGS"/*.deb "$PKGS"/*.cdx.json "$PKGS/install.sh" "$PKGS/SHA256SUMS-linux.txt"; do [ -f "$f" ] && cp "$f" "$KIT/releases/$VERSION/"; done
[ "$RPM" = 1 ] && cp "$PKGS"/*.rpm "$KIT/releases/$VERSION/"
[ ! -e "$KIT/releases/$VERSION/SHA256SUMS-linux.txt.sig" ] || die "unexpected SHA256SUMS signature from the build"

step "the live $CHANNEL channel and its packages, verified (mirror.py)"
LIVE=$WORK/live-mirror
rm -rf "$LIVE"
python3 crates/khandaq-publish/scripts/mirror.py --base "$BASE" --out "$LIVE" --channel "$CHANNEL" --no-content \
    --verify "$PUBLISH" --keys crates/khandaq-update/keys
mkdir -p "$KIT/live/$CHANNEL" "$KIT/mac"
for f in manifest.json manifest.json.sig timestamp.json timestamp.json.sig; do cp "$LIVE/$CHANNEL/$f" "$KIT/live/$CHANNEL/"; done
python3 - "$LIVE/$CHANNEL" "$KIT/mac" "$VERSION" <<'PY'
import json, pathlib, shutil, sys
live, mac, version = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), sys.argv[3]
m = json.loads((live / "manifest.json").read_text(encoding="utf-8"))
assert m["version"] == version, f"the live channel is {m['version']}, this release {version}: extend the kit for an upgrade"
for a in m["artifacts"]:
    assert a["platform"].startswith("macos-"), f"unexpected live artifact {a['platform']} {a['package']}"
    shutil.copyfile(live / a["path"], mac / a["path"].rsplit("/", 1)[-1])
    print(f"kept: {a['platform']} {a['package']} {a['path']} {a['sha256']}")
print(f"live sequence {m['sequence']}: sign stage 2 with --sequence {m['sequence'] + 1} or higher")
PY

step "public keys (committed production keys) and the signing script"
mkdir -p "$KIT/keys"
for k in release timestamp recovery; do tr -d '\r' <"crates/khandaq-update/keys/$k.pub" >"$KIT/keys/$k.pub"; done
tr -d '\r' <packaging/keys/release-files.pub >"$KIT/keys/release-files.pub"
tr -d '\r' <packaging/linux/sign-release.sh >"$KIT/sign-release.sh"
RPMFILE=
[ "$RPM" = 1 ] && RPMFILE=khandaq-$VERSION-1.x86_64.rpm
extra=$(python3 -c '
import json, sys
pk = [{"platform": "linux-x86_64", "package": "deb", "file": sys.argv[3]},
      {"platform": "linux-x86_64", "package": "deb-desktop", "file": sys.argv[5]}]
if sys.argv[4]:
    pk.append({"platform": "linux-x86_64", "package": "rpm", "file": sys.argv[4]})
print(json.dumps({"channel": sys.argv[1], "notes": sys.argv[2], "packages": pk}))' \
    "$CHANNEL" "Al-Khandaq $VERSION for macOS and Linux: stable release." "$(basename "$DEB")" "$RPMFILE" "$(basename "$DESKTOP_DEB")")
kit_json "$KIT" 2 "$VERSION" "$COMMIT" "$extra"
printf '\nStage 2 kit: %s (%s)\n' "$KIT" "$(du -sh "$KIT" | cut -f1)"
