# %post for khandaq-desktop ($1 = 1 on install, 2 on upgrade). RPM does not say
# which version it replaced, and an app before 1.2.0 would keep running the old
# one and could not approve fixes: end every session's app, to be opened anew.
if [ "$1" -ge 2 ]; then
    pkill -x khandaq-app >/dev/null 2>&1 || :
fi
