#!/usr/bin/env bash
# The owner's OFFLINE signing step of a Windows release (docs/release-runbook.md,
# "Windows release with the self-signed certificate"). Runs on the offline
# signing machine (macOS or Linux) with bash, python3, openssl, osslsigncode
# (brew install osslsigncode) and khandaq-publish (on PATH or in
# $KHANDAQ_PUBLISH). No network is used.
#
#   once      bash sign-windows.sh make-cert --out <folder on the key USB> [--subject "Akhund Baba"] [--years 10]
#             makes the self-signed code-signing certificate: codesign.key
#             (private, passphrase-protected: keep it with the other offline
#             keys), codesign.crt / codesign.cer (public) and
#             codesign.sha256 (the thumbprint to pin in
#             crates/khandaq-update/keys/authenticode.sha256). Give the
#             packaging machine codesign.cer and codesign.sha256 only.
#
#   stage 1   bash sign-windows.sh stage1 --kit <stage1 kit> --cert codesign.crt --cert-key codesign.key \
#                 --files-key <release-files.key>
#             Authenticode-signs the programs into <kit>/signed/, writes
#             khandaq-binaries.sha256 over the signed programs and signs it
#             (release-file key) -> return the kit folder
#
#   stage 2   bash sign-windows.sh stage2 --kit <stage2 kit> --out <new folder> --cert codesign.crt \
#                 --cert-key codesign.key --files-key <release-files.key> --release-key <update-release.key> \
#                 --timestamp-key <update-timestamp.key> --sequence <above the live one>
#             Authenticode-signs the MSI, signs SHA256SUMS-windows.txt
#             (release-file key), a new channel manifest that keeps every
#             artifact of the live one (Mac, Linux) and adds the MSI (release
#             key), and its first timestamp (timestamp key), then verifies it
#             all against the public keys in the kit, which are the
#             repository's committed production keys. Result: <out>/upload,
#             the exact tree to upload (bucket layout), and <out>/signed.json.
#
# The certificate is self-signed: Windows shows "Unknown publisher" for it,
# and Al-Khandaq's agent accepts it for updates only because its thumbprint
# is pinned in the agent. Signatures carry no RFC 3161 timestamp (that needs
# the network), so they verify until the certificate expires.
set -euo pipefail

die() { echo "sign-windows.sh: $*" >&2; exit 1; }
step() { printf '\n==> %s\n' "$*"; }

STAGE=${1:-}
[ $# -gt 0 ] && shift
KIT= OUT= CERT= CERT_KEY= FILES_KEY= RELEASE_KEY= TIMESTAMP_KEY= SEQUENCE= SUBJECT="Akhund Baba" YEARS=10
while [ $# -gt 0 ]; do
    case $1 in
        --kit) KIT=$2; shift 2 ;;
        --out) OUT=$2; shift 2 ;;
        --cert) CERT=$2; shift 2 ;;
        --cert-key) CERT_KEY=$2; shift 2 ;;
        --files-key) FILES_KEY=$2; shift 2 ;;
        --release-key) RELEASE_KEY=$2; shift 2 ;;
        --timestamp-key) TIMESTAMP_KEY=$2; shift 2 ;;
        --sequence) SEQUENCE=$2; shift 2 ;;
        --subject) SUBJECT=$2; shift 2 ;;
        --years) YEARS=$2; shift 2 ;;
        -h|--help) sed -n '2,36p' "$0"; exit 0 ;;
        *) die "unknown option $1" ;;
    esac
done

# OpenSSL 3 (Homebrew's, which osslsigncode uses) rather than macOS's LibreSSL.
OPENSSL=${OPENSSL:-}
if [ -z "$OPENSSL" ]; then
    for c in /opt/homebrew/opt/openssl@3/bin/openssl /usr/local/opt/openssl@3/bin/openssl openssl; do
        if command -v "$c" >/dev/null 2>&1; then OPENSSL=$c; break; fi
    done
fi
[ -n "$OPENSSL" ] || die "openssl not found"
sha256() { if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }
# Lower-case SHA-256 of a certificate's DER bytes: what the agent pins.
cert_thumbprint() { "$OPENSSL" x509 -in "$1" -noout -fingerprint -sha256 | sed 's/.*=//; s/://g' | tr 'A-F' 'a-f'; }
run() { "$@" || die "failed: $*"; }

case $STAGE in
    make-cert)
        [ -n "$OUT" ] || die "make-cert needs --out"
        case $YEARS in ''|*[!0-9]*) die "--years must be a number" ;; esac
        mkdir -p "$OUT"
        OUT=$(cd "$OUT" && pwd)
        for f in codesign.key codesign.crt codesign.cer codesign.sha256; do [ ! -e "$OUT/$f" ] || die "$OUT/$f exists already"; done
        step "self-signed code-signing certificate: CN=$SUBJECT, $YEARS years"
        CFG=$(mktemp)
        trap 'rm -f "$CFG"' EXIT
        cat >"$CFG" <<EOF
[req]
distinguished_name = dn
x509_extensions = v3
prompt = no
[dn]
CN = $SUBJECT
O = $SUBJECT
[v3]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = codeSigning
subjectKeyIdentifier = hash
EOF
        if [ -z "${KQ_CODESIGN_PASS:-}" ]; then
            echo "Choose a passphrase for the private key and keep it with the other offline key passphrases."
            read -rsp "Passphrase: " KQ_CODESIGN_PASS; echo
            read -rsp "Again: " again; echo
            [ "$KQ_CODESIGN_PASS" = "$again" ] || die "the passphrases differ"
            [ ${#KQ_CODESIGN_PASS} -ge 12 ] || die "use at least 12 characters"
        fi
        export KQ_CODESIGN_PASS
        (umask 077 && run "$OPENSSL" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -aes-256-cbc             -pass env:KQ_CODESIGN_PASS -out "$OUT/codesign.key")
        run "$OPENSSL" req -new -x509 -config "$CFG" -key "$OUT/codesign.key" -passin env:KQ_CODESIGN_PASS -sha256 -days $((YEARS * 365 + YEARS / 4)) \
            -set_serial "0x$("$OPENSSL" rand -hex 16)" -out "$OUT/codesign.crt"
        run "$OPENSSL" x509 -in "$OUT/codesign.crt" -outform DER -out "$OUT/codesign.cer"
        cert_thumbprint "$OUT/codesign.crt" >"$OUT/codesign.sha256"
        "$OPENSSL" x509 -in "$OUT/codesign.crt" -noout -subject -dates
        cat <<EOF

Done. Keep $OUT/codesign.key with the offline keys (back it up like them).
Give the packaging machine only these two public files:
  $OUT/codesign.cer
  $OUT/codesign.sha256   ($(cat "$OUT/codesign.sha256"))
That thumbprint goes into crates/khandaq-update/keys/authenticode.sha256 before the release is built.
EOF
        exit 0
        ;;
    stage1|stage2) ;;
    *) die "first argument: make-cert, stage1 or stage2 (see --help)" ;;
esac

[ -d "$KIT" ] || die "--kit: no such folder: $KIT"
KIT=$(cd "$KIT" && pwd)
# Absolute paths: the manifest step runs in another folder.
abs() { [ -z "$1" ] || [ ! -f "$1" ] && printf '%s' "$1" || printf '%s/%s' "$(cd "$(dirname "$1")" && pwd)" "$(basename "$1")"; }
CERT=$(abs "$CERT") CERT_KEY=$(abs "$CERT_KEY") FILES_KEY=$(abs "$FILES_KEY") RELEASE_KEY=$(abs "$RELEASE_KEY") TIMESTAMP_KEY=$(abs "$TIMESTAMP_KEY")
[ -f "$FILES_KEY" ] || die "--files-key: no such file: $FILES_KEY"
[ -f "$CERT" ] || die "--cert: no such file: $CERT"
[ -f "$CERT_KEY" ] || die "--cert-key: no such file: $CERT_KEY"
command -v osslsigncode >/dev/null || die "osslsigncode not found (brew install osslsigncode)"
PUBLISH=${KHANDAQ_PUBLISH:-$(command -v khandaq-publish || true)}
[ -n "$PUBLISH" ] && [ -x "$PUBLISH" ] || die "khandaq-publish not found: put it on PATH or set KHANDAQ_PUBLISH"
PY=()
for c in python3 python; do
    if $c -c 'import sys; sys.exit(sys.version_info < (3, 8))' 2>/dev/null; then PY=("$c"); break; fi
done
[ ${#PY[@]} -gt 0 ] || die "python 3.8+ not found"
json() { "${PY[@]}" -c "import json,sys; d=json.load(open(sys.argv[1], encoding='utf-8')); print(eval(sys.argv[2], {'d': d}))" "$1" "$2" | tr -d '\r'; }

step "check the kit against kit.json"
[ "$(json "$KIT/kit.json" 'd["stage"]')" = "${STAGE#stage}" ] || die "$KIT is not a Windows $STAGE kit"
[ "$(json "$KIT/kit.json" 'd.get("os")')" = windows ] || die "$KIT is not a Windows kit"
VERSION=$(json "$KIT/kit.json" 'd["version"]')
echo "Al-Khandaq $VERSION for Windows, commit $(json "$KIT/kit.json" 'd["commit"]')"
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

step "the code-signing certificate is the pinned one"
THUMB=$(cert_thumbprint "$CERT")
grep -qix "$THUMB" "$KEYS/authenticode.sha256" ||
    die "certificate $THUMB is not in the kit's authenticode.sha256: this build's agents would refuse what it signs"
"$OPENSSL" x509 -in "$CERT" -noout -subject -enddate
"$OPENSSL" x509 -in "$CERT" -noout -checkend $((30 * 86400)) >/dev/null || die "the certificate expires within 30 days"
echo "thumbprint $THUMB (pinned)"
if [ -z "${KQ_CODESIGN_PASS:-}" ]; then
    printf 'Passphrase of %s: ' "$CERT_KEY" >&2
    read -rs KQ_CODESIGN_PASS
    echo >&2
fi
export KQ_CODESIGN_PASS
# Before osslsigncode, which would ask again on the terminal after a wrong passphrase.
KEY_PUB=$("$OPENSSL" pkey -in "$CERT_KEY" -passin env:KQ_CODESIGN_PASS -pubout 2>/dev/null) || die "wrong passphrase for $CERT_KEY"
[ -n "$KEY_PUB" ] && [ "$KEY_PUB" = "$("$OPENSSL" x509 -in "$CERT" -noout -pubkey)" ] || die "$CERT_KEY does not belong to $CERT"

# Signs $1 in place: SHA-256, no timestamp (offline), then verifies it against
# the certificate alone and checks the leaf is the pinned one.
authenticode() {
    local f=$1 tmp="$1.signing"
    rm -f "$tmp"
    run osslsigncode sign -certs "$CERT" -key "$CERT_KEY" -readpass <(printf '%s' "$KQ_CODESIGN_PASS") \
        -h sha256 -n "Al-Khandaq" -i "https://al-khandaq.com" -in "$f" -out "$tmp" >/dev/null
    mv "$tmp" "$f"
    osslsigncode verify -CAfile "$CERT" -require-leaf-hash "sha256:$THUMB" -in "$f" >"$f.verify.log" 2>&1 ||
        { cat "$f.verify.log" >&2; rm -f "$f.verify.log"; die "the signature of $f does not verify"; }
    rm -f "$f.verify.log"
    echo "signed $(basename "$f")"
}

if [ "$STAGE" = stage1 ]; then
    S=$KIT/signed
    [ ! -e "$S" ] || die "$S exists already (delete it to sign again)"
    mkdir -p "$S"
    step "Authenticode: the programs"
    EXES=()
    while IFS= read -r line; do EXES+=("${line%$'\r'}"); done < <(json "$KIT/kit.json" '"\n".join(d["programs"])')
    for exe in "${EXES[@]}"; do
        cp "$KIT/bin/$exe" "$S/$exe"
        authenticode "$S/$exe"
    done
    step "khandaq-binaries.sha256 over the signed programs (release-file key)"
    # CRLF, as build-windows.ps1 writes it: the signature covers these bytes.
    for exe in "${EXES[@]}"; do printf '%s  %s\r\n' "$(sha256 "$S/$exe")" "$exe"; done >"$S/khandaq-binaries.sha256"
    cat "$S/khandaq-binaries.sha256"
    run "$PUBLISH" sign-files --key "$FILES_KEY" "$S/khandaq-binaries.sha256"
    run "$PUBLISH" verify-files --keys "$KEYS/release-files.pub" "$S/khandaq-binaries.sha256"
    printf '\nStage 1 done. Return the kit folder (with signed/) to the packaging machine:\n  %s\n' "$KIT"
    exit 0
fi

# --- stage 2 -------------------------------------------------------------------
for v in OUT RELEASE_KEY TIMESTAMP_KEY SEQUENCE; do [ -n "${!v}" ] || die "stage2 needs --$(echo "$v" | tr 'A-Z_' 'a-z-')"; done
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

step "the live $CHANNEL manifest (sequence $LIVE_SEQ) and its packages"
mkdir -p "$OUT/live"
cp -R "$LIVE" "$OUT/live/$CHANNEL"
"${PY[@]}" - "$LIVE/manifest.json" "$KIT/live-packages" "$OUT/live/$CHANNEL" <<'PY' || die "the kit's packages do not match the live manifest"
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
MSI=$(json "$KIT/kit.json" '[p["file"] for p in d["packages"] if p["package"] == "msi"][0]')
step "Authenticode: $MSI"
authenticode "$REL/$MSI"

step "SHA256SUMS-windows.txt (release-file key)"
[ ! -e "$REL/SHA256SUMS-windows.txt" ] || die "unexpected SHA256SUMS-windows.txt in the kit"
(cd "$REL" && for f in *; do printf '%s  %s\n' "$(sha256 "$f")" "$f"; done) >"$OUT/SHA256SUMS-windows.txt"
mv "$OUT/SHA256SUMS-windows.txt" "$REL/"
cat "$REL/SHA256SUMS-windows.txt"
run "$PUBLISH" sign-files --key "$FILES_KEY" "$REL/SHA256SUMS-windows.txt"
run "$PUBLISH" verify-files --keys "$KEYS/release-files.pub" "$REL/SHA256SUMS-windows.txt"
mkdir -p "$OUT/upload/keys"
cp "$CERT" "$OUT/upload/keys/al-khandaq-codesign.crt"

step "update manifest ($CHANNEL, sequence $SEQUENCE): the live packages plus Windows"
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
    assert not a["platform"].startswith("windows-"), f"the live manifest has a Windows package already: {a['path']}"
    subject = a.get("authenticode_subject")
    print(f"{a['platform']}:{a['package']}:{a['path']}" + (f":{subject}" if subject else ""))
for p in kit["packages"]:
    print(f"{p['platform']}:{p['package']}:../../upload/releases/{kit['version']}/{p['file']}" + (f":{p['subject']}" if p.get("subject") else ""))
PY
PKGS=()
while IFS= read -r line; do PKGS+=("${line%$'\r'}"); done <"$OUT/packages.txt"   # bash 3.2 (macOS): no mapfile
rm "$OUT/packages.txt"
ARGS=(release --key "$RELEASE_KEY" --channel "$CHANNEL" --sequence "$SEQUENCE" --version "$VERSION" --out "$OUT/channel")
[ -z "$MIN_VERSION" ] || ARGS+=(--min-version "$MIN_VERSION")
ARGS+=(--notes "$NOTES")
for p in "${PKGS[@]}"; do ARGS+=(--package "$p"); done
(cd "$OUT/live/$CHANNEL" && run "$PUBLISH" "${ARGS[@]}")
step "first timestamp for sequence $SEQUENCE (timestamp key)"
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
        print(f"added  {a['platform']} {a['package']} {a['path']} ({a['size']} bytes, signer {a.get('authenticode_subject')!r})")
print(f"sequence {new['sequence']}, rollout {new['rollout']['percent']} %, expires {new['expires_at']}")
PY

step "the upload tree"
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
"${PY[@]}" - "$OUT" "$VERSION" "$CHANNEL" "$SEQUENCE" "$THUMB" "$SIGNED_AT" <<'PY'
import hashlib, json, pathlib, sys
out, version, ch, seq, thumb, at = sys.argv[1:]
up = pathlib.Path(out) / "upload"
files = {p.relative_to(up).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(up.rglob("*")) if p.is_file()}
json.dump({"version": version, "channel": ch, "sequence": int(seq), "authenticode_sha256": thumb,
           "signed_at": at, "files": files}, open(pathlib.Path(out) / "signed.json", "w", encoding="utf-8"), indent=2)
for rel in files:
    print(f"  {rel}")
PY
cat <<EOF

Stage 2 done ($SIGNED_AT). Carry this folder to the online machine:
  $OUT
Upload it today, before the daily timestamp run at 03:00 UTC.
EOF
