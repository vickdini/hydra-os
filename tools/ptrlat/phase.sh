#!/bin/bash
# phase.sh NAME SECS [STEP...]: one pointer latency phase on ptr_vm.sh's VM (console shown and
# logged in when called): starts ptrrec, shows the desktop, moves the pointer every 16 ms for
# SECS s while STEPs run (control steps; "=N" waits N s before the next), back to the console
# (the display service prints its [ptrlat] block), prints ptrrec's block.
R=/opt/u2604; D=$R/tmp/os119ptr; TREE=$(cd "$(dirname "$0")/../.." && pwd); C="bash $TREE/tools/ptrlat/ctl.sh"
NAME=$1; SECS=$2; shift 2; LOGN=${LOGN:-ptr1}
echo "PHASE $NAME $(date +%T)"
[ -n "$PRE" ] && $C "%ctrl" "%alt" "$PRE" "~4" >/dev/null
[ -n "$PRE2" ] && $C "$PRE2" "~4" >/dev/null
# (w17-e: the display service records its log only when switched on; off by default)
$C "%ctrl" "%alt" "linux prof ptrlat on" "~2" >/dev/null
$C "%ctrl" "%alt" "linux chroot /ubuntu /usr/bin/bash -c 'cd /var/tmp;cat ptrrec.elf>ptrrec;chmod 755 ptrrec;echo PHASE-$NAME;echo hydra|sudo -S setsid ./ptrrec $((SECS+2)) 5 >/var/tmp/pr.out 2>&1 &'" "~3" "%ctrl-alt-f2" "~4" >/dev/null
cp $TREE/tools/ptrlat/ptrmove.py $D/tree/tools/; (chroot $R python3 /tmp/os119ptr/tree/tools/ptrmove.py /tmp/os119ptr/qmp.sock $SECS 16 > $D/move-$NAME.txt 2>&1 &)
for s in "$@"; do
    if [ "${s:0:1}" = "=" ]; then sleep ${s:1}; else $C "$s" >/dev/null; fi
done
while pgrep -f "ptrmove.py /tmp/os119ptr/qmp.sock" >/dev/null; do sleep 1; done
sleep 3
ne() { tr -d '\000' < $D/$LOGN.log | grep -ac '\[ptrlat\] E'; }
n0=$(ne)
$C "%ctrl-alt-f1" >/dev/null
for i in $(seq 1 120); do [ "$(ne)" -gt "$n0" ] && break; sleep 1; done
sleep 2
$C "%ctrl" "%alt" "linux chroot /ubuntu /usr/bin/bash -c 'cat /var/tmp/pr.out'" "~6" >/dev/null
[ -n "$POST" ] && $C "$POST" "~8" >/dev/null
[ -n "$POST2" ] && $C "$POST2" "~8" >/dev/null
cat $D/move-$NAME.txt
echo "PHASE-END $NAME $(date +%T)"
