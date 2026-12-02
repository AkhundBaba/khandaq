# %postun for khandaq ($1 = 0 on erase, 1 on upgrade). RPM has no purge:
# data in /var/lib/khandaq, /var/log/khandaq and /var/cache/khandaq is kept.
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1 || :
    if [ "$1" -ge 1 ]; then
        systemctl try-restart khandaq-agent.service >/dev/null 2>&1 || :
    fi
fi
if [ "$1" -eq 0 ]; then
    echo "Al-Khandaq: data, including quarantined files, kept in /var/lib/khandaq, /var/log/khandaq and /var/cache/khandaq; delete them to purge."
fi
