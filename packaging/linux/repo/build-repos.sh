#!/usr/bin/env bash
# Builds the static apt and yum repositories (unsigned) for one release.
#
#   packaging/linux/repo/build-repos.sh --out TREE [--debs DIR] [--rpms DIR] [--suite stable]
#
# TREE gets the bucket layout (docs/release-runbook.md, "Bucket layout"):
#
#   apt/pool/main/k/<package>/<file>.deb
#   apt/dists/<suite>/main/binary-amd64/Packages(.gz)
#   apt/dists/<suite>/Release                     sign with sign-repos.sh (offline)
#   apt/khandaq.sources                           what users put in /etc/apt/sources.list.d/
#   yum/<file>.rpm, yum/repodata/...              createrepo_c
#   yum/khandaq.repo                              what users put in /etc/yum.repos.d/
#
# The repositories carry the current release only (the agent keeps its own N-1
# package for rollback). Index timestamps come from SOURCE_DATE_EPOCH, so the
# same packages give the same indexes. Needs apt-utils (apt-ftparchive) for
# apt and createrepo-c for yum (Ubuntu: sudo apt-get install apt-utils createrepo-c).
set -euo pipefail

OUT= DEBS= RPMS= SUITE=stable
BASE_URL=${KHANDAQ_REPO_URL:-https://downloads.al-khandaq.com/al-khandaq}
while [ $# -gt 0 ]; do
    case $1 in
        --out) OUT=$2; shift 2 ;;
        --debs) DEBS=$2; shift 2 ;;
        --rpms) RPMS=$2; shift 2 ;;
        --suite) SUITE=$2; shift 2 ;;
        --base-url) BASE_URL=$2; shift 2 ;;
        *) echo "unknown option $1" >&2; exit 2 ;;
    esac
done
[ -n "$OUT" ] || { echo "--out is required" >&2; exit 2; }
[ -n "$DEBS$RPMS" ] || { echo "give --debs and/or --rpms" >&2; exit 2; }
case $SUITE in *[!a-z0-9-]*|'') echo "--suite: letters, digits, dashes" >&2; exit 2 ;; esac
export TZ=UTC LC_ALL=C
SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(date +%s)}
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)

if [ -n "$DEBS" ]; then
    shopt -s nullglob
    debs=("$DEBS"/*.deb)
    [ ${#debs[@]} -gt 0 ] || { echo "no .deb in $DEBS" >&2; exit 1; }
    A=$OUT/apt
    for d in "${debs[@]}"; do
        pkg=$(dpkg-deb -f "$d" Package)
        install -Dm644 "$d" "$A/pool/main/${pkg:0:1}/$pkg/$(basename "$d")"
    done
    BIN=$A/dists/$SUITE/main/binary-amd64
    mkdir -p "$BIN"
    (cd "$A" && apt-ftparchive packages pool) >"$BIN/Packages"
    gzip -9nc "$BIN/Packages" >"$BIN/Packages.gz"
    date_r=$(date -R -u -d "@$SOURCE_DATE_EPOCH")
    (cd "$A/dists/$SUITE" && apt-ftparchive \
        -o APT::FTPArchive::Release::Origin="Akhund Baba" \
        -o APT::FTPArchive::Release::Label="Al-Khandaq" \
        -o APT::FTPArchive::Release::Suite="$SUITE" \
        -o APT::FTPArchive::Release::Codename="$SUITE" \
        -o APT::FTPArchive::Release::Architectures="amd64" \
        -o APT::FTPArchive::Release::Components="main" \
        -o APT::FTPArchive::Release::Description="Al-Khandaq packages" \
        -o APT::FTPArchive::Release::Date="$date_r" \
        release .) >"$OUT/Release.tmp"
    mv "$OUT/Release.tmp" "$A/dists/$SUITE/Release"
    cat >"$A/khandaq.sources" <<SRC
Types: deb
URIs: $BASE_URL/apt
Suites: $SUITE
Components: main
Architectures: amd64
Signed-By: /usr/share/keyrings/khandaq-archive-keyring.gpg
SRC
    echo "apt: ${#debs[@]} packages, $A/dists/$SUITE/Release (unsigned)"
fi

if [ -n "$RPMS" ]; then
    shopt -s nullglob
    rpms=("$RPMS"/*.rpm)
    [ ${#rpms[@]} -gt 0 ] || { echo "no .rpm in $RPMS" >&2; exit 1; }
    Y=$OUT/yum
    mkdir -p "$Y"
    for r in "${rpms[@]}"; do install -m644 "$r" "$Y/"; done
    createrepo_c --quiet --revision "$SOURCE_DATE_EPOCH" --set-timestamp-to-revision \
        --general-compress-type=gz --unique-md-filenames "$Y" >/dev/null
    cat >"$Y/khandaq.repo" <<REPO
[khandaq]
name=Al-Khandaq
baseurl=$BASE_URL/yum
enabled=1
# The repository metadata is signed (repomd.xml.asc) and lists every package's
# SHA-256; the packages themselves carry no RPM signature.
repo_gpgcheck=1
gpgcheck=0
gpgkey=$BASE_URL/keys/khandaq-archive-keyring.asc
REPO
    echo "yum: ${#rpms[@]} packages, $Y/repodata/repomd.xml (unsigned)"
fi
