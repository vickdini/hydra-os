#!/bin/sh
# Hydra remote desktop (tools/rdp): at logout, stop this user's RDP server and gate, so nothing
# of a session that ended keeps listening (hydra-rdp-session starts them again at the next login)
u=$(id -u)
for sig in TERM KILL; do
    pkill -"$sig" -u "$u" -f '^/bin/bash /usr/local/libexec/hydra-rdp-session' 2>/dev/null
    pkill -"$sig" -u "$u" -x krdpserver 2>/dev/null
    pkill -"$sig" -u "$u" -f '^/usr/bin/python3 /usr/local/libexec/hydra-rdp-gate' 2>/dev/null
    pgrep -u "$u" -x krdpserver >/dev/null || break
    sleep 1
done
exit 0
