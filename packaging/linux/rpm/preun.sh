# %preun for khandaq ($1 = 0 on erase, 1 on upgrade).
if [ "$1" -eq 0 ]; then
    if [ -d /run/systemd/system ]; then
        systemctl disable --now khandaq-agent.service >/dev/null 2>&1 || :
    fi
    pkill -x khandaq-tray >/dev/null 2>&1 || :
    pkill -x khandaq-app >/dev/null 2>&1 || :
    # Canaries and decoy credential files in every home (a changed decoy stays).
    /usr/bin/khandaq-agent service remove-decoys || echo "Al-Khandaq: some decoy files could not be removed." >&2
fi
