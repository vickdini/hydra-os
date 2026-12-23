#!/bin/bash
# VM test of AF_UNIX datagrams (w26-n; docs/unix-dgram.md): boots an overlay of the pool,
# one phase a boot (tests/unix-dgram/vm-guest.sh):
#   main   the unixdgram test (as root and as nobody), max_dgram_qlen, /dev/null from
#          Python, /sys/class/net and its counters, logger and syslog(3) to a receiver bound
#          at /dev/log, cups installed if missing (install-services.sh), cups and a
#          systemd-notify unit as Type=notify: active only after READY=1
#   after  the next boot: cups started by the manager, the same checks
#   restart  datagrams queued while lx-ipc is killed and restarts (restart.py)
# One VM at a time (vmslot); the overlay is deleted at the end. Run as root in WSL with the
# tree built (dist/x86_64/kernel.iso, esp/bin/unixdgram.elf):
#   [LOGIN=1] bash tests/unix-dgram/vm-test.sh [PHASE...]     (main after by default)
# Results: scratch/w26n/vm-PHASE.txt (the W26N lines) and scratch/w26n/vm-PHASE.log.
R=/opt/u2604
TREE=$(cd "$(dirname "$0")/../.." && pwd)
TAG=os151dg
D=$R/tmp/$TAG
PORT=${PORT:-18951}
OUT=$TREE/scratch/w26n
mkdir -p "$OUT"
[ $# -gt 0 ] || set -- main after
mountpoint -q $R/proc || mount -t proc proc $R/proc
for m in sys dev dev/pts; do mountpoint -q $R/$m || mount --bind /$m $R/$m; done
for m in e; do mkdir -p $R/mnt/$m; mountpoint -q $R/mnt/$m || mount --bind /mnt/$m $R/mnt/$m; done
mkdir -p $D/www
cp "$TREE/dist/x86_64/kernel.iso" $D/kernel.iso
cp "$TREE/tests/unix-dgram/vm-guest.sh" "$TREE/tools/services/install-services.sh" "$TREE/esp/bin/unixdgram.elf" "$TREE/tests/unix-dgram/restart.py" $D/www/
[ "${KEEP_OVERLAY:-0}" = 1 ] && [ -e $R/root/pool/$TAG.qcow2 ] ||
    { rm -f $R/root/pool/$TAG.qcow2; chroot $R qemu-img create -q -f qcow2 -F qcow2 -b /root/pool/hydrapool.qcow2 /root/pool/$TAG.qcow2; }
chroot $R bash -c "cd /tmp/$TAG/www && exec python3 -m http.server $PORT --bind 127.0.0.1" >$D/http.log 2>&1 &
HTTP=$!
trap 'kill $HTTP 2>/dev/null; [ "${KEEP_OVERLAY:-0}" = 1 ] || rm -f $R/root/pool/$TAG.qcow2; rm -rf $D' EXIT
for phase in "$@"; do
    RUN="cd $TREE && HYDRA_ISO=/tmp/$TAG/kernel.iso timeout 2400 python3 tools/hydra_run.py --accel kvm --smp 2 --shared-host --disk /root/pool/$TAG.qcow2 --log /tmp/$TAG/vm-$phase.log --no-cancel --wait 2000 --until 'Powering off|CPU EXCEPTION|KERNEL PANIC'"
    C="linux chroot /ubuntu /usr/bin/bash -c 'curl -s http://10.0.2.2:$PORT/vm-guest.sh -o /tmp/g.sh;echo hydra|sudo -S env W26N_VM=1 bash /tmp/g.sh $phase http://10.0.2.2:$PORT 2>&1|grep W26N;echo hydra|sudo -S /sbin/poweroff -f'"
    STEPS=('~150' '%ctrl-alt-f1' '~4' '@hydra' '~2' '@hydra' '~4' "$C")
    if [ "$phase" = restart ]; then
        # datagrams queued across an lx-ipc restart (tests/unix-dgram/restart.py)
        C1="linux chroot /ubuntu /usr/bin/bash -c 'rm -f /tmp/w26n-go /tmp/w26n-ready;curl -s http://10.0.2.2:$PORT/restart.py -o /tmp/r.py;(setsid python3 /tmp/r.py </dev/null >/tmp/r.out 2>&1 &);sleep 8;ls /tmp/w26n-ready'"
        C2="linux chroot /ubuntu /usr/bin/bash -c 'touch /tmp/w26n-go;sleep 25;cat /tmp/w26n-rst.txt /tmp/r.out;echo hydra|sudo -S /sbin/poweroff -f'"
        STEPS=('~150' '%ctrl-alt-f1' '~4' '@hydra' '~2' '@hydra' '~4' "$C1" '~12' 'service kill lx_ipc' '~30' "$C2")
    fi
    ARGS=""
    for a in "${STEPS[@]}"; do ARGS="$ARGS $(printf '%q' "$a")"; done
    echo "== phase $phase ($(date +%T))"
    chroot $R /usr/local/bin/vmslot /bin/bash -c "$RUN $ARGS > /tmp/$TAG/harness-$phase.txt 2>&1"
    cp $D/vm-$phase.log "$OUT/vm-$phase.log" 2>/dev/null
    tr -d '\000\r' <"$OUT/vm-$phase.log" | grep -a 'W26N' | grep -av 'grep W26N' | sed 's/.*W26N/W26N/' >"$OUT/vm-$phase.txt"
    cat "$OUT/vm-$phase.txt"
    grep -aE 'CPU EXCEPTION|KERNEL PANIC' "$OUT/vm-$phase.log" | head -3
done
# LOGIN=1: tools/test_session.py's "login" case on the same overlay (a normal SDDM login into
# KDE, polkit, Restart: the session's Type=notify user units now wait for READY=1 too)
if [ "${LOGIN:-0}" = 1 ]; then
    echo "== KDE login (tools/test_session.py login; $(date +%T))"
    chroot $R /usr/local/bin/vmslot /bin/bash -c "cd $TREE && SESSION_OUT=/tmp/$TAG HYDRA_ISO=/tmp/$TAG/kernel.iso timeout 1500 python3 tools/test_session.py --pool /root/pool/hydrapool.qcow2 --disk /root/pool/$TAG.qcow2 --shared-host --smp 2 login" 2>&1 | tail -25 | tee "$OUT/vm-login.txt"
    cp $D/session_login.log "$OUT/vm-session-login.log" 2>/dev/null
fi
