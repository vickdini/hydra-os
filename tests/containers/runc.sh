#!/bin/bash
# w26-k "runc" phase (tests/containers/vm-docker.sh runc): runc run of a minimal bundle
# (/usr/bin/echo and its libraries) 12 times, no Docker: each run and delete timed
# (review 1: only in a test VM, started by vm-guest.sh)
[ "${W26K_GUEST:-}" = 1 ] || { echo "$0: only in a test VM (vm-guest.sh)"; exit 1; }
B=/var/tmp/w26k-runc; rm -rf $B; mkdir -p $B/rootfs/{proc,dev,sys,etc,tmp,bin}
for f in /usr/bin/echo $(ldd /usr/bin/echo | grep -o '/[^ ]*'); do mkdir -p $B/rootfs$(dirname $f); cp $f $B/rootfs$f; done
cd $B && runc spec && sed -i 's/"terminal": true/"terminal": false/; s/"sh"$/"\/usr\/bin\/echo", "W26K-RUNC-HELLO"/' config.json
ok=0; stuck=0
for i in $(seq 1 12); do
    echo "  start $i"; t0=${EPOCHREALTIME/./}
    timeout -s KILL 20 unshare -m --propagation private runc --debug --log /tmp/r$i.log run w26kc$i > /tmp/r$i.out 2>&1 < /dev/null
    rc=$?; t1=${EPOCHREALTIME/./}
    if grep -q W26K-RUNC-HELLO /tmp/r$i.out; then ok=$((ok+1)); else stuck=$((stuck+1)); fi
    echo "run $i rc=$rc $(( (t1 - t0) / 1000 )) ms $(grep -c W26K-RUNC-HELLO /tmp/r$i.out)"
    if [ $rc -ne 0 ]; then echo "  last log: $(tail -n 4 /tmp/r$i.log | cut -c1-200 | tr '\n' ';')"; ps -eo pid,ppid,args | grep -a 'runc' | grep -v grep | cut -c1-120; fi
    echo "  delete $i"; timeout -s KILL 10 runc delete -f w26kc$i >/dev/null 2>&1; echo "  deleted $i rc=$?"
done
echo "ok $ok stuck $stuck"
