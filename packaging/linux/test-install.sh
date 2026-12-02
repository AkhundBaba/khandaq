#!/usr/bin/env bash
# Install, remove and purge test for the khandaq .deb on a clean Ubuntu with
# systemd as PID 1 (CI: .github/workflows/ci.yml, job linux-install).
#
#   sudo packaging/linux/test-install.sh <folder with khandaq_*.deb> [--keep-going]
#
# 1. Records every path, unit, user and group named like the product.
# 2. apt installs khandaq (and khandaq-desktop when its .deb is there):
#    the unit must be enabled and running, and the agent must answer.
# 3. apt remove: the agent is stopped, the unit and programs are gone, data
#    and agent.toml are kept (as docs/admin-guide.md section 19.2 says).
# 4. apt purge: nothing new may remain except the documented leftovers:
#    the groups khandaq and khandaq-admin, the licence ledger
#    (/var/lib/khandaq-licence) and the update trust ledger
#    (/var/lib/khandaq-update).
#
# Never run it on a machine where Al-Khandaq is installed for real: it
# refuses when the package or the unit is already there.
set -euo pipefail

DEBS=${1:?usage: test-install.sh <folder with khandaq_*.deb>}
DEBS=$(cd "$DEBS" && pwd)
UNIT=khandaq-agent.service
WORK=$(mktemp -d)
FAILED=0

say() { printf '\n==> %s\n' "$*"; }
fail() { printf 'FAIL: %s\n' "$*" >&2; FAILED=1; }
need() { [ -e "$1" ] || fail "missing after install: $1"; }
gone() { [ ! -e "$1" ] || fail "still there: $1"; }

[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 2; }
[ -d /run/systemd/system ] || { echo "needs systemd as PID 1" >&2; exit 2; }
if dpkg-query -W -f='${Status}' khandaq 2>/dev/null | grep -q installed || systemctl cat "$UNIT" >/dev/null 2>&1; then
    echo "Al-Khandaq is already installed here; this test only runs on a clean machine" >&2
    exit 2
fi
AGENT_DEB=$(ls "$DEBS"/khandaq_*.deb | head -n1)
DESKTOP_DEB=$(ls "$DEBS"/khandaq-desktop_*.deb 2>/dev/null | head -n1 || true)

# Everything on the system named like the product, minus this checkout, the
# build trees and pseudo file systems. One sorted list per kind.
snapshot() {
    local out=$1
    local skip=(/proc /sys /dev /mnt /tmp /var/tmp "$WORK" "$DEBS")
    [ -n "${GITHUB_WORKSPACE:-}" ] && skip+=("$GITHUB_WORKSPACE")
    [ -n "${CARGO_TARGET_DIR:-}" ] && skip+=("$CARGO_TARGET_DIR")
    [ -n "${SUDO_USER:-}" ] && skip+=("$(getent passwd "$SUDO_USER" | cut -d: -f6)/.cargo" "$(getent passwd "$SUDO_USER" | cut -d: -f6)/.rustup")
    [ -n "${SKIP_PATHS:-}" ] && read -r -a extra <<<"$SKIP_PATHS" && skip+=("${extra[@]}")
    local prune=()
    for p in "${skip[@]}"; do prune+=(-path "$p" -o); done
    find / \( "${prune[@]}" -false \) -prune -o \( -iname '*khandaq*' -o -iname '*alkhandaq*' -o -iname 'al-khandaq*' \) -print 2>/dev/null |
        LC_ALL=C sort >"$out.paths"
    { systemctl list-unit-files --no-legend --no-pager; systemctl list-units --all --no-legend --no-pager; } 2>/dev/null |
        awk '{print $1}' | grep -i khandaq | LC_ALL=C sort -u >"$out.units" || true
    getent group | cut -d: -f1 | grep -i khandaq | LC_ALL=C sort >"$out.groups" || true
    getent passwd | cut -d: -f1 | grep -i khandaq | LC_ALL=C sort >"$out.users" || true
    crontab -l 2>/dev/null | grep -i khandaq >"$out.cron" || true
}

# Lines in $2 that are not in $1.
added() { LC_ALL=C comm -13 "$1" "$2"; }

say "before: what is named like the product"
snapshot "$WORK/before"
wc -l "$WORK"/before.* | sed 's/^/    /'

say "apt install $(basename "$AGENT_DEB") ${DESKTOP_DEB:+$(basename "$DESKTOP_DEB")}"
export DEBIAN_FRONTEND=noninteractive
apt-get install -y -q "$AGENT_DEB" ${DESKTOP_DEB:+"$DESKTOP_DEB"}
systemctl is-enabled --quiet "$UNIT" || fail "$UNIT is not enabled after install"
for i in $(seq 1 36); do
    systemctl is-active --quiet "$UNIT" && /usr/bin/khandaq status --json >"$WORK/status.json" 2>/dev/null && break
    sleep 5
done
systemctl is-active --quiet "$UNIT" || fail "$UNIT is not running after install"
[ -s "$WORK/status.json" ] || fail "the agent did not answer 'khandaq status' within 3 minutes"
for p in /usr/bin/khandaq-agent /usr/bin/khandaq /usr/bin/khandaq-tray /etc/khandaq/agent.toml \
    /etc/xdg/autostart/khandaq-tray.desktop /var/lib/khandaq /run/khandaq/khandaq.sock; do
    need "$p"
done
[ "$(stat -c '%a %U' /etc/khandaq/agent.toml)" = "600 root" ] || fail "agent.toml is not 0600 root"
getent group khandaq >/dev/null || fail "group khandaq missing"
getent group khandaq-admin >/dev/null || fail "group khandaq-admin missing"
if [ -n "$DESKTOP_DEB" ]; then
    need /usr/bin/khandaq-app
    need /usr/share/applications/al-khandaq.desktop
    need /usr/share/polkit-1/actions/af.akhundbaba.khandaq.policy
fi

say "apt remove: programs and unit go, data and settings stay"
apt-get remove -y -q khandaq ${DESKTOP_DEB:+khandaq-desktop}
systemctl is-active --quiet "$UNIT" && fail "$UNIT still running after remove"
systemctl cat "$UNIT" >/dev/null 2>&1 && fail "$UNIT still known to systemd after remove"
for p in /usr/bin/khandaq-agent /usr/bin/khandaq /usr/bin/khandaq-tray /usr/bin/khandaq-app /usr/lib/systemd/system/$UNIT; do
    gone "$p"
done
need /var/lib/khandaq
need /etc/khandaq/agent.toml
pgrep -x khandaq-agent >/dev/null && fail "a khandaq-agent process is still running"

say "apt purge: only the documented leftovers remain"
apt-get purge -y -q khandaq ${DESKTOP_DEB:+khandaq-desktop}
snapshot "$WORK/after"
# docs/admin-guide.md section 19.2, "Remains after purge".
allowed='^/var/lib/khandaq-licence(/|$)|^/var/lib/khandaq-update(/|$)'
left=$(added "$WORK/before.paths" "$WORK/after.paths" | grep -Ev "$allowed" || true)
[ -z "$left" ] || fail "files left after purge:
$left"
units=$(added "$WORK/before.units" "$WORK/after.units")
[ -z "$units" ] || fail "units left after purge: $units"
groups=$(added "$WORK/before.groups" "$WORK/after.groups" | grep -Evx 'khandaq|khandaq-admin' || true)
[ -z "$groups" ] || fail "unexpected groups left: $groups"
users=$(added "$WORK/before.users" "$WORK/after.users")
[ -z "$users" ] || fail "users left after purge: $users"
cron=$(added "$WORK/before.cron" "$WORK/after.cron")
[ -z "$cron" ] || fail "cron entries left: $cron"
echo "    documented leftovers present:"
added "$WORK/before.paths" "$WORK/after.paths" | grep -E "$allowed" | sed 's/^/      /' || true
added "$WORK/before.groups" "$WORK/after.groups" | sed 's/^/      group /' || true

rm -rf "$WORK"
if [ "$FAILED" = 0 ]; then
    say "install, remove and purge are clean"
else
    say "FAILED (see above)"
    exit 1
fi
