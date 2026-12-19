#!/bin/sh
# One-time restoration of the pinned original application; no firmware flash.
PATH=/bin:/usr/bin:/sbin:/usr/sbin
export PATH
unset LD_PRELOAD
APP=/usr/data/lib/app/sdDongle
v=$(md5sum "$APP")
[ "${v%% *}" = 072a49a35ef94668f379f65b9fd39a7c ] || exec chrt -f 50 /usr/bin/sdDongle "$@"
CFG=/usr/data/camod
if [ -f "$CFG/showui.before" ] && [ ! -L "$CFG/showui.before" ]; then
    old=$(cat "$CFG/showui.before")
    case "$old" in 0|1) setprop persist.sys.cp.showui "$old" ;; esac
fi
setprop sys.system.version 20260813091900CA
for n in huinfo hu111.native bridge111.native; do
    p=/usr/data/diag/$n.on
    if [ -f "$p" ] && [ ! -L "$p" ]; then rm -f "$p"; fi
done
if [ ! -L "$CFG" ]; then
    rm -f "$CFG/build" "$CFG/showui.before"
    rmdir "$CFG" 2>/dev/null || :
fi
tmp=/usr/data/lib/.camod_stock_restore
[ ! -e "$tmp" ] && [ ! -L "$tmp" ] || exit 1
ln "$APP" "$tmp" || exit 1
mv "$tmp" /usr/data/lib/sdDongle || exit 1
rm "$APP"
rmdir /usr/data/lib/app 2>/dev/null || :
sync
exec chrt -f 50 /usr/data/lib/sdDongle "$@"
