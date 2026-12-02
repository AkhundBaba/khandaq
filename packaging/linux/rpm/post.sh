# %post for khandaq ($1 = 1 on install, 2 on upgrade).
for g in khandaq khandaq-admin; do
    getent group "$g" >/dev/null || groupadd -r "$g"
done
if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ] && id "$SUDO_USER" >/dev/null 2>&1; then
    usermod -aG khandaq,khandaq-admin "$SUDO_USER"
    echo "Al-Khandaq: added user '$SUDO_USER' to groups khandaq and khandaq-admin; log out and back in to use them."
else
    echo "Al-Khandaq: to let a user see status run 'usermod -aG khandaq USER' (add khandaq-admin to approve fixes)."
fi
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1 || :
    if [ "$1" -eq 1 ]; then
        systemctl enable --now khandaq-agent.service >/dev/null 2>&1 || echo "Al-Khandaq: could not start khandaq-agent; see journalctl -u khandaq-agent" >&2
    fi
fi
