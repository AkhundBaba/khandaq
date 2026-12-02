#!/usr/bin/env bash
# Uploads the result of `sign-release.sh stage2` (Linux) or `sign-windows.sh
# stage2` (Windows) to the download bucket from
# the ONLINE machine, then checks the public URL (docs/release-runbook.md).
# Run from the repository checkout of the release commit.
#
#   bash packaging/linux/publish-release.sh --signed <stage 2 --out folder>            # checks + plan only
#   bash packaging/linux/publish-release.sh --signed <stage 2 --out folder> --upload   # then upload + public check
#
# Environment (docs/release-runbook.md O1): AWS_PROFILE=khandaq-r2,
# AWS_DEFAULT_REGION=auto, S3_ENDPOINT=https://<account id>.r2.cloudflarestorage.com
# Needs bash, curl, python3, the AWS CLI, gpg and khandaq-publish.
set -euo pipefail

die() { echo "publish-release.sh: $*" >&2; exit 1; }
step() { printf '\n==> %s\n' "$*"; }
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
DEST=s3://khandaq-downloads/al-khandaq
BASE=https://downloads.al-khandaq.com/al-khandaq
SIGNED= UPLOAD=0
while [ $# -gt 0 ]; do
    case $1 in
        --signed) SIGNED=$2; shift 2 ;;
        --upload) UPLOAD=1; shift ;;
        --dest) DEST=$2; shift 2 ;;
        --base) BASE=${2%/}; shift 2 ;;
        -h|--help) sed -n '2,12p' "$0"; exit 0 ;;
        *) die "unknown option $1" ;;
    esac
done
[ -f "$SIGNED/signed.json" ] || die "--signed: no signed.json in '$SIGNED'"
SIGNED=$(cd "$SIGNED" && pwd)
PY=()
for c in python3 python "py -3"; do
    # shellcheck disable=SC2086
    if $c -c 'import sys; sys.exit(sys.version_info < (3, 8))' 2>/dev/null; then read -r -a PY <<<"$c"; break; fi
done
[ ${#PY[@]} -gt 0 ] || die "python 3.8+ not found"
json() { "${PY[@]}" -c "import json,sys; d=json.load(open(sys.argv[1], encoding='utf-8')); print(eval(sys.argv[2], {'d': d}))" "$1" "$2" | tr -d '\r'; }
VERSION=$(json "$SIGNED/signed.json" 'd["version"]')
CHANNEL=$(json "$SIGNED/signed.json" 'd["channel"]')
SEQUENCE=$(json "$SIGNED/signed.json" 'd["sequence"]')
FPR=$(json "$SIGNED/signed.json" 'd.get("archive_key_fingerprint") or ""')
if [ -n "$FPR" ]; then
    echo "Al-Khandaq $VERSION for Linux: $CHANNEL sequence $SEQUENCE, archive key $FPR, signed $(json "$SIGNED/signed.json" 'd["signed_at"]')"
else
    echo "Al-Khandaq $VERSION for Windows: $CHANNEL sequence $SEQUENCE, certificate $(json "$SIGNED/signed.json" 'd["authenticode_sha256"]'), signed $(json "$SIGNED/signed.json" 'd["signed_at"]')"
fi

step "the upload tree is exactly what was signed"
"${PY[@]}" - "$SIGNED" <<'PY' || die "the upload folder differs from signed.json (copied incompletely or changed)"
import hashlib, json, pathlib, sys
out = pathlib.Path(sys.argv[1])
want = json.loads((out / "signed.json").read_text(encoding="utf-8"))["files"]
up = out / "upload"
have = {p.relative_to(up).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in up.rglob("*") if p.is_file()}
assert have == want, sorted(set(have.items()) ^ set(want.items()))
print(f"{len(have)} files match")
PY

step "the live $CHANNEL channel is still older"
LIVE=$(curl -fsS "$BASE/$CHANNEL/manifest.json") || die "cannot read $BASE/$CHANNEL/manifest.json"
LIVE_SEQ=$(printf '%s' "$LIVE" | "${PY[@]}" -c 'import json,sys; print(json.load(sys.stdin)["sequence"])' | tr -d '\r')
echo "live sequence $LIVE_SEQ"
[ "$LIVE_SEQ" -lt "$SEQUENCE" ] || die "the bucket already has $CHANNEL sequence $LIVE_SEQ (>= $SEQUENCE): someone published since the kit was made; sign again with a higher --sequence"
# Agents refuse a timestamp older than one they have seen. If the daily Worker
# ran after the offline signing, the new timestamp would be refused until the
# next run: sign stage 2 again instead.
LIVE_TS=$(curl -fsS "$BASE/$CHANNEL/timestamp.json" | "${PY[@]}" -c 'import json,sys; print(json.load(sys.stdin)["sequence"])' | tr -d '\r') \
    || die "cannot read $BASE/$CHANNEL/timestamp.json"
NEW_TS=$(json "$SIGNED/upload/$CHANNEL/timestamp.json" 'd["sequence"]')
echo "live timestamp sequence $LIVE_TS, new $NEW_TS"
[ "$LIVE_TS" -lt "$NEW_TS" ] || die "the daily timestamp ran after the offline signing (live $LIVE_TS >= new $NEW_TS): run stage 2 again with a new --out"

step "upload plan (r2.py --plan)"
"${PY[@]}" "$ROOT/crates/khandaq-publish/scripts/r2.py" upload --src "$SIGNED/upload" --dest "$DEST" --plan
[ "$UPLOAD" = 1 ] || { printf '\nPlan only. Review it, then run again with --upload.\n'; exit 0; }

# The daily timestamp Worker runs at 03:00 UTC; a manifest replaced while it
# runs makes that run fail (it retries the next day), so keep clear of it.
now=$(date -u +%H%M)
[ "$now" -lt 0245 ] || [ "$now" -gt 0320 ] || die "it is $(date -u +%H:%M) UTC: wait until after 03:20 UTC (daily timestamp run)"
case $DEST in s3://*)
    [ -n "${S3_ENDPOINT:-}" ] || die "S3_ENDPOINT is not set (docs/release-runbook.md O1)"
    [ -n "${AWS_PROFILE:-}${AWS_ACCESS_KEY_ID:-}" ] || die "set AWS_PROFILE=khandaq-r2"
    export AWS_DEFAULT_REGION=${AWS_DEFAULT_REGION:-auto} ;;
esac

step "upload to $DEST"
"${PY[@]}" "$ROOT/crates/khandaq-publish/scripts/r2.py" upload --src "$SIGNED/upload" --dest "$DEST" \
    --log "$SIGNED/upload-log.jsonl"

step "check the public URL"
if [ -z "$FPR" ]; then
    # Windows: every uploaded file is served byte for byte.
    "${PY[@]}" - "$SIGNED" "$BASE" <<'PY' || die "the public URL does not serve what was uploaded"
import hashlib, json, pathlib, sys, time, urllib.request
out, base = pathlib.Path(sys.argv[1]), sys.argv[2]
files = json.loads((out / "signed.json").read_text(encoding="utf-8"))["files"]
for rel, sha in sorted(files.items()):
    req = urllib.request.Request(f"{base}/{rel}?check={int(time.time())}", headers={"User-Agent": "khandaq-publish-check"})
    data = urllib.request.urlopen(req, timeout=120).read()
    assert hashlib.sha256(data).hexdigest() == sha, f"{rel} differs"
    print(f"OK {rel}")
PY
    printf '\nPublished. On a Windows PC with Al-Khandaq: khandaq update check\n'
    exit 0
fi
bash "$ROOT/packaging/linux/check-public-release.sh" --base "$BASE" --channel "$CHANNEL" --version "$VERSION" \
    --sequence "$SEQUENCE" --archive-fpr "$FPR"
