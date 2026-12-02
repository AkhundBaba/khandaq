#!/usr/bin/env bash
# Signs the apt and yum indexes built by build-repos.sh with the OpenPGP
# archive key (offline; packaging/build-signed-release.ps1 does the same on Windows).
#
#   packaging/linux/repo/sign-repos.sh --tree TREE --key <key id or fingerprint> [--suite stable]
#
# Writes apt/dists/<suite>/InRelease and Release.gpg, yum/repodata/repomd.xml.asc
# and keys/khandaq-archive-keyring.{asc,gpg} (the public key users install).
# GNUPGHOME selects the keyring (keep it on the offline medium).
set -euo pipefail
TREE= KEY= SUITE=stable
while [ $# -gt 0 ]; do
    case $1 in
        --tree) TREE=$2; shift 2 ;;
        --key) KEY=$2; shift 2 ;;
        --suite) SUITE=$2; shift 2 ;;
        *) echo "unknown option $1" >&2; exit 2 ;;
    esac
done
[ -n "$TREE" ] && [ -n "$KEY" ] || { echo "--tree and --key are required" >&2; exit 2; }
G=(gpg --batch --yes --local-user "$KEY" --digest-algo SHA512)
signed=0
R=$TREE/apt/dists/$SUITE/Release
if [ -f "$R" ]; then
    "${G[@]}" --clearsign -o "${R%Release}InRelease" "$R"
    "${G[@]}" --armor --detach-sign -o "$R.gpg" "$R"
    signed=1
fi
M=$TREE/yum/repodata/repomd.xml
if [ -f "$M" ]; then
    "${G[@]}" --armor --detach-sign -o "$M.asc" "$M"
    signed=1
fi
[ $signed = 1 ] || { echo "nothing to sign under $TREE" >&2; exit 1; }
mkdir -p "$TREE/keys"
gpg --batch --yes --armor --export "$KEY" >"$TREE/keys/khandaq-archive-keyring.asc"
gpg --batch --yes --export "$KEY" >"$TREE/keys/khandaq-archive-keyring.gpg"
echo "signed with $(gpg --batch --with-colons --fingerprint "$KEY" | awk -F: '/^fpr/{print $10; exit}')"
