#!/bin/sh
# Removes Al-Khandaq from this Mac (macOS installer packages cannot uninstall
# themselves). Installed as /usr/local/libexec/al-khandaq/uninstall.sh:
#
#   sudo /usr/local/libexec/al-khandaq/uninstall.sh [--purge] [--quarantine=keep|restore|delete]
#
#   --purge       also delete the data, logs, agent.toml and each person's app
#                 files. Quarantined files stay unless they are deleted below.
#   --quarantine  what to do with quarantined files. Asks when run from a
#                 terminal and there are any; otherwise keep.
#
# Always kept: the licence record, /etc/khandaq/policy.d and the groups khandaq
# and khandaq-admin. Safe to run again after a removal that stopped half way.

LIBEXEC=/usr/local/libexec/al-khandaq
AGENT=$LIBEXEC/khandaq-agent
LABEL=org.alkhandaq.agent
PLIST=/Library/LaunchDaemons/$LABEL.plist
DATA="/Library/Application Support/Al-Khandaq"
QUARANTINE=$DATA/quarantine

usage() { /usr/bin/sed -n '5,13p' "$0" | /usr/bin/sed 's/^# \{0,1\}//'; }

PURGE=0
ACTION=
for arg in "$@"; do
    case $arg in
        --purge) PURGE=1 ;;
        --quarantine=keep | --quarantine=restore | --quarantine=delete) ACTION=${arg#--quarantine=} ;;
        -h | --help) usage; exit 0 ;;
        *) echo "unknown option: $arg" >&2; usage >&2; exit 2 ;;
    esac
done

if [ "$(/usr/bin/id -u)" -ne 0 ]; then
    echo "run it with sudo" >&2
    exit 1
fi

# One failed step must not stop the rest; the exit code and last line report it.
FAILED=0
fail() { echo "Al-Khandaq: $*" >&2; FAILED=1; }

quarantine_items() {
    set -- "$QUARANTINE"/*.json
    if [ -e "$1" ]; then echo "$#"; else echo 0; fi
}

job_loaded() { /bin/launchctl print "system/$LABEL" >/dev/null 2>&1; }

# Each person's own files, deleted as that person so a link in their home
# cannot lead root anywhere.
purge_user_files() {
    /usr/bin/dscl . -list /Users UniqueID | while read -r name uid; do
        [ "$uid" -ge 501 ] 2>/dev/null || continue
        home=$(/usr/bin/dscl . -read "/Users/$name" NFSHomeDirectory | /usr/bin/sed 's/^NFSHomeDirectory: //')
        [ -d "$home" ] || continue
        /usr/bin/sudo -n -u "$name" /bin/rm -rf -- \
            "$home/.local/state/khandaq" \
            "$home/Library/WebKit/org.alkhandaq.app" \
            "$home/Library/Caches/org.alkhandaq.app" \
            "$home/Library/HTTPStorages/org.alkhandaq.app" \
            "$home/Library/Application Support/org.alkhandaq.app" \
            "$home/Library/Preferences/org.alkhandaq.app.plist" \
            "$home/Library/Saved Application State/org.alkhandaq.app.savedState" >/dev/null 2>&1 || true
    done
}

items=$(quarantine_items)
if [ -z "$ACTION" ] && [ "$items" -gt 0 ] && [ -t 0 ]; then
    printf '%s file(s) are in quarantine. Keep them, restore them all, or delete them? Restore only files you trust. [K/r/d] ' "$items"
    read -r answer
    case $answer in
        r | R | restore) ACTION=restore ;;
        d | D | delete) ACTION=delete ;;
    esac
fi
ACTION=${ACTION:-keep}

# The menu-bar app of everyone logged in.
for uid in $(/bin/ps -axo uid=,comm= | /usr/bin/awk '/Al-Khandaq.app\/Contents\/MacOS\/khandaq-app$/ {print $1}' | /usr/bin/sort -u); do
    /bin/launchctl bootout "gui/$uid/org.alkhandaq.app" >/dev/null 2>&1 || true
done
/usr/bin/pkill -f '/Applications/Al-Khandaq.app/Contents/MacOS/khandaq-app' >/dev/null 2>&1 || true

# The daemon. The agent's own uninstall may fail or the binary may be gone
# already, so make sure here: a plist left behind would be retried for ever.
if [ -x "$AGENT" ]; then
    "$AGENT" service uninstall || true
fi
tries=0
while job_loaded && [ "$tries" -lt 20 ]; do
    /bin/launchctl bootout "system/$LABEL" >/dev/null 2>&1 || true
    tries=$((tries + 1))
    job_loaded && /bin/sleep 2
done
/bin/rm -f "$PLIST" || fail "could not delete $PLIST"
STOPPED=1
if job_loaded; then
    STOPPED=0
    fail "the agent could not be stopped; restart this Mac to finish stopping it."
fi

# Canaries and decoy credential files in every home, once the daemon cannot
# plant them again (a decoy someone changed stays).
if [ "$STOPPED" = 1 ] && [ -x "$AGENT" ]; then
    "$AGENT" service remove-decoys || echo "Al-Khandaq: some decoy files could not be removed." >&2
fi

# After the daemon stopped (it would quarantine restored files again) and
# before its binary goes.
if [ "$ACTION" != keep ] && [ "$(quarantine_items)" -gt 0 ]; then
    if [ "$STOPPED" = 0 ] || [ ! -x "$AGENT" ]; then
        fail "quarantined files were left in $QUARANTINE: the agent is still running or its program is missing."
    elif ! "$AGENT" service "$ACTION-quarantine"; then
        fail "some quarantined files could not be handled; they stay in $QUARANTINE."
    fi
fi

/bin/rm -f /Library/LaunchAgents/org.alkhandaq.app.plist || fail "could not delete the login item"
/bin/rm -rf /Applications/Al-Khandaq.app || fail "could not delete /Applications/Al-Khandaq.app"
/bin/rm -f /usr/local/bin/khandaq /usr/local/bin/khandaq-agent || fail "could not delete the command-line tools"

if [ "$PURGE" = 1 ]; then
    left=$(quarantine_items)
    if [ "$left" -gt 0 ] && [ "$ACTION" != delete ]; then
        /usr/bin/find "$DATA" -mindepth 1 -maxdepth 1 ! -name quarantine -exec /bin/rm -rf {} + || fail "could not delete all of $DATA"
        echo "Kept $left quarantined file(s) in $QUARANTINE, where they cannot run."
        echo "To get them back, reinstall and restore them in the app. To delete them: sudo rm -rf '$DATA'"
    else
        /bin/rm -rf "$DATA" || fail "could not delete $DATA"
    fi
    /bin/rm -rf /Library/Logs/Al-Khandaq /private/var/run/khandaq || fail "could not delete the logs"
    /bin/rm -f /private/etc/khandaq/agent.toml || fail "could not delete agent.toml"
    /bin/rmdir /private/etc/khandaq/policy.d 2>/dev/null || true
    /bin/rmdir /private/etc/khandaq 2>/dev/null || true
    purge_user_files
else
    echo "Kept $DATA, /Library/Logs/Al-Khandaq and /etc/khandaq/agent.toml. Run with --purge to delete them."
fi
echo "Groups khandaq and khandaq-admin were kept; remove them with 'sudo dseditgroup -o delete'."

# Last, and only after success: this folder holds this script and the agent,
# which a second run needs.
if [ "$FAILED" = 0 ]; then
    /bin/rm -rf "$LIBEXEC" || fail "could not delete $LIBEXEC"
fi
if [ "$FAILED" = 0 ]; then
    for id in org.alkhandaq.pkg org.alkhandaq.agent.pkg; do
        /usr/sbin/pkgutil --forget "$id" >/dev/null 2>&1 || true
    done
    echo "Al-Khandaq removed."
else
    echo "Al-Khandaq was only partly removed; see the messages above, then run this script again." >&2
fi
exit "$FAILED"
