# %preun for khandaq-desktop ($1 = 0 on erase, 1 on upgrade): end every session's app.
if [ "$1" -eq 0 ]; then
    pkill -x khandaq-app >/dev/null 2>&1 || :
fi
