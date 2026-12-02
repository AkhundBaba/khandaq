#!/bin/sh
# Installs Al-Khandaq from .deb files in this script's folder (or given paths):
#
#   sudo ./install.sh            khandaq, plus khandaq-desktop on a desktop
#   sudo ./install.sh --server   khandaq only (no GUI, no WebKitGTK)
#   sudo ./install.sh ./khandaq_1.0.0-1_amd64.deb ...
#
# It verifies the files against SHA256SUMS-linux.txt when that file is next
# to them, then lets apt resolve dependencies. Nothing is downloaded except
# Ubuntu's own dependency packages through apt.
set -eu

die() { echo "install.sh: $*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "run as root: sudo $0 $*"
command -v apt-get >/dev/null || die "this installer is for Ubuntu/Debian (apt); use the .rpm on Fedora/RHEL"

dir=$(cd "$(dirname "$0")" && pwd)
arch=$(dpkg --print-architecture)
server=0
debs=""
for a in "$@"; do
    case $a in
        --server) server=1 ;;
        -h|--help) sed -n '2,9p' "$0"; exit 0 ;;
        *.deb) [ -f "$a" ] || die "no such file: $a"; debs="$debs $(cd "$(dirname "$a")" && pwd)/$(basename "$a")" ;;
        *) die "unknown argument: $a" ;;
    esac
done

newest() { # newest matching .deb by version
    ls "$dir"/"$1"_*_"$arch".deb 2>/dev/null | sort -V | tail -n1
}

if [ -z "$debs" ]; then
    base=$(newest khandaq)
    [ -n "$base" ] || die "no khandaq_*_$arch.deb next to this script"
    debs=$base
    desktop=$(newest khandaq-desktop)
    # A desktop session or display manager means this is a desktop machine.
    if [ "$server" = 0 ] && [ -n "$desktop" ] && { systemctl is-enabled display-manager >/dev/null 2>&1 || [ -n "${XDG_CURRENT_DESKTOP:-}" ]; }; then
        debs="$debs $desktop"
    fi
fi

if [ -f "$dir/SHA256SUMS-linux.txt" ]; then
    for d in $debs; do
        want=$(grep " $(basename "$d")\$" "$dir/SHA256SUMS-linux.txt" | cut -d' ' -f1 || true)
        [ -n "$want" ] || die "$(basename "$d") is not listed in SHA256SUMS-linux.txt"
        have=$(sha256sum "$d" | cut -d' ' -f1)
        [ "$want" = "$have" ] || die "checksum mismatch for $(basename "$d")"
    done
    echo "Checksums OK."
else
    echo "warning: SHA256SUMS-linux.txt not found; skipping checksum verification." >&2
fi

echo "Installing:$debs"
# apt installs local files by path and pulls their dependencies from the
# configured Ubuntu archives. SUDO_USER is kept so postinst can add the
# invoking user to the khandaq groups.
# shellcheck disable=SC2086
apt-get install -y $debs

echo
systemctl --no-pager --lines=0 status khandaq-agent.service 2>/dev/null || true
echo
echo "Al-Khandaq is installed. Try: khandaq-agent status"
echo "Remove with: sudo apt remove khandaq khandaq-desktop   (purge deletes data: sudo apt purge khandaq)"
