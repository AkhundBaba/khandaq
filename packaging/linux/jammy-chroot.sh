#!/usr/bin/env bash
# An Ubuntu 22.04 (jammy) build root inside a newer Ubuntu or WSL, for Linux
# release builds. The glibc a release is built against is the oldest it runs on
# cleanly: built on 24.04 (glibc 2.39), every command prints "weak version
# `GLIBC_2.39' not found" on 22.04 and Debian 12. A chroot needs no second WSL
# disk or Docker, only about 2 GB under ROOT; the toolchain, the cargo cache and
# the source stay in your home folder, which is shared with the chroot.
#
#   sudo bash packaging/linux/jammy-chroot.sh setup
#       once: debootstrap jammy into ROOT, install the build packages, add you
#   sudo -E bash packaging/linux/jammy-chroot.sh run -- <command ...>
#       runs <command> in the chroot as you, in the current folder (which must
#       be under /home), with the build environment variables passed through
#   sudo bash packaging/linux/jammy-chroot.sh remove
#
# Example (stage 1 of a Linux release, docs/release-runbook.md):
#   cd ~/khandaq-src
#   KHANDAQ_RELEASE_BUILD=1 SOURCE_DATE_EPOCH=$(git log -1 --format=%ct) \
#   CARGO_TARGET_DIR=~/.cache/khandaq-target-jammy \
#   sudo -E bash packaging/linux/jammy-chroot.sh run -- \
#       bash packaging/linux/release-kit.sh stage1 --work ~/khandaq-release/<v>
#
# Use a target folder of its own (CARGO_TARGET_DIR above): build scripts compiled
# on the newer system would not run in the chroot. Needs debootstrap
# (sudo apt install debootstrap).
set -euo pipefail

ROOT=${KHANDAQ_JAMMY_ROOT:-/var/lib/khandaq-jammy}
MIRROR=${KHANDAQ_JAMMY_MIRROR:-http://archive.ubuntu.com/ubuntu}
# The build packages of .github/workflows/release.yml, plus what build-linux.sh
# and release-kit.sh call.
PACKAGES="build-essential pkg-config dpkg-dev binutils git python3 ca-certificates curl
libwebkit2gtk-4.1-dev libsoup-3.0-dev libjavascriptcoregtk-4.1-dev
libayatana-appindicator3-dev librsvg2-dev"
# Passed through to "run" (sudo -E keeps them; nothing else is).
PASS="KHANDAQ_RELEASE_BUILD SOURCE_DATE_EPOCH CARGO_TARGET_DIR CARGO_BUILD_JOBS KHANDAQ_LICENSED_FONTS_DIR
KHANDAQ_PUBLISH KHANDAQ_GLIBC_MAX OUT"

die() { echo "jammy-chroot.sh: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "run with sudo"
USER_NAME=${SUDO_USER:-}
[ -n "$USER_NAME" ] && [ "$USER_NAME" != root ] || die "run with sudo from your own account"
USER_ID=$(id -u "$USER_NAME")
USER_HOME=$(getent passwd "$USER_NAME" | cut -d: -f6)

MOUNTS=(proc sys dev dev/pts home)
mount_all() {
    mountpoint -q "$ROOT/proc" || mount -t proc proc "$ROOT/proc"
    mountpoint -q "$ROOT/sys" || mount --rbind /sys "$ROOT/sys"
    mountpoint -q "$ROOT/dev" || mount --rbind /dev "$ROOT/dev"
    mountpoint -q "$ROOT/home" || mount --bind /home "$ROOT/home"
    cp -L /etc/resolv.conf "$ROOT/etc/resolv.conf"
}
umount_all() {
    local m
    for ((i = ${#MOUNTS[@]} - 1; i >= 0; i--)); do
        m=$ROOT/${MOUNTS[$i]}
        mountpoint -q "$m" && umount -R "$m" 2>/dev/null || true
    done
}

case ${1:-} in
setup)
    command -v debootstrap >/dev/null || die "debootstrap not found: sudo apt install debootstrap"
    if [ ! -x "$ROOT/usr/bin/apt-get" ]; then
        mkdir -p "$ROOT"
        debootstrap --variant=minbase --components=main,universe jammy "$ROOT" "$MIRROR"
    fi
    cat >"$ROOT/etc/apt/sources.list" <<EOF
deb $MIRROR jammy main universe
deb $MIRROR jammy-updates main universe
deb $MIRROR jammy-security main universe
EOF
    trap 'rc=$?; umount_all; exit $rc' EXIT
    mount_all
    # shellcheck disable=SC2086
    chroot "$ROOT" /bin/bash -c "export DEBIAN_FRONTEND=noninteractive LC_ALL=C
        apt-get update -q && apt-get install -y -q --no-install-recommends $(echo $PACKAGES) && apt-get clean"
    if ! chroot "$ROOT" getent passwd "$USER_NAME" >/dev/null; then
        chroot "$ROOT" groupadd -g "$(id -g "$USER_NAME")" "$USER_NAME" 2>/dev/null || true
        chroot "$ROOT" useradd -M -d "$USER_HOME" -u "$USER_ID" -g "$(id -g "$USER_NAME")" -s /bin/bash "$USER_NAME"
    fi
    echo "jammy build root ready: $ROOT ($(chroot "$ROOT" ldd --version | head -n1))"
    ;;
run)
    shift
    [ "${1:-}" = -- ] && shift
    [ $# -gt 0 ] || die "run -- <command ...>"
    [ -x "$ROOT/usr/bin/apt-get" ] || die "no build root at $ROOT: run setup first"
    case $PWD in /home/*) ;; *) die "run it from a folder under /home (the only part shared with the chroot)" ;; esac
    trap 'rc=$?; umount_all; exit $rc' EXIT
    mount_all
    env_args=(HOME="$USER_HOME" USER="$USER_NAME" LOGNAME="$USER_NAME" LC_ALL=C.UTF-8 TERM="${TERM:-dumb}"
        PATH="$USER_HOME/.cargo/bin:/usr/local/bin:/usr/bin:/bin")
    for v in $PASS; do [ -z "${!v+x}" ] || env_args+=("$v=${!v}"); done
    printf -v cmd '%q ' "$@"
    chroot --userspec="$USER_ID:$(id -g "$USER_NAME")" "$ROOT" /usr/bin/env -i "${env_args[@]}" \
        /bin/bash -c "cd $(printf %q "$PWD") && $cmd"
    ;;
remove)
    umount_all
    for m in "${MOUNTS[@]}"; do mountpoint -q "$ROOT/$m" && die "$ROOT/$m is still mounted"; done
    rm -rf --one-file-system "$ROOT"
    echo "removed $ROOT"
    ;;
*)
    sed -n '2,26p' "$0"
    exit 2
    ;;
esac
