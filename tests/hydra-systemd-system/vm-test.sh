#!/bin/bash
# VM test of Hydra's system-unit manager (w25-s; docs/systemd-system-units.md): boots an
# overlay of the pool four times, one phase each (tests/hydra-systemd-system/vm-guest.sh):
#   first    the first boot with the manager: it writes the baseline and leaves (nothing
#            enabled for it); the greeter's start is measured; then Manager=off
#   off      a boot without the manager: the greeter's start again; Manager=auto again
#   install  tools/services/install-services.sh avahi cups chrony, then docker: the
#            services start; lpstat -r, the web UI on :631, avahi-browse -a, chronyc
#   after    the next boot of the same overlay: the services run again, the same checks,
#            docker's failures; the greeter's start with the manager running
# Then, unless NO_LOGIN=1, tools/test_session.py's "login" case on the same overlay (a
# normal SDDM login into KDE, polkit, Restart). One VM at a time (vmslot); the overlay is
# deleted at the end. Run as root in WSL with the tree built (dist/x86_64/kernel.iso):
#   bash tests/hydra-systemd-system/vm-test.sh [PHASE...]     (all four by default)
# Timing boots: phases time-on:N and time-off:N (the greeter's start with the manager running
# the installed services, and with Manager=off), alternating, e.g. KEEP_OVERLAY=1 after an
# install: ... vm-test.sh time-on:1 time-off:1 time-on:2 time-off:2 (each sets the next).
# Results: scratch/w25s/vm-PHASE.txt (the W25S lines) and scratch/w25s/vm-PHASE.log.
R=/opt/u2604
TREE=$(cd "$(dirname "$0")/../.." && pwd)
TAG=os147sys
D=$R/tmp/$TAG
PORT=${PORT:-18948}
OUT=$TREE/scratch/w25s
mkdir -p "$OUT"
[ $# -gt 0 ] || set -- first off install after
mountpoint -q $R/proc || mount -t proc proc $R/proc
for m in sys dev dev/pts; do mountpoint -q $R/$m || mount --bind /$m $R/$m; done
for m in e; do mkdir -p $R/mnt/$m; mountpoint -q $R/mnt/$m || mount --bind /mnt/$m $R/mnt/$m; done
mkdir -p $D/www
cp "$TREE/dist/x86_64/kernel.iso" $D/kernel.iso
cp "$TREE/tests/hydra-systemd-system/vm-guest.sh" "$TREE/tools/services/install-services.sh" $D/www/
[ "${KEEP_OVERLAY:-0}" = 1 ] && [ -e $R/root/pool/$TAG.qcow2 ] ||
    { rm -f $R/root/pool/$TAG.qcow2; chroot $R qemu-img create -q -f qcow2 -F qcow2 -b /root/pool/hydrapool.qcow2 /root/pool/$TAG.qcow2; }
chroot $R bash -c "cd /tmp/$TAG/www && exec python3 -m http.server $PORT --bind 127.0.0.1" >$D/http.log 2>&1 &
HTTP=$!
trap 'kill $HTTP 2>/dev/null; [ "${KEEP_OVERLAY:-0}" = 1 ] || rm -f $R/root/pool/$TAG.qcow2; rm -rf $D' EXIT
for name in "$@"; do
    phase=${name%%:*}
    name=${name//:/-}
    RUN="cd $TREE && HYDRA_ISO=/tmp/$TAG/kernel.iso timeout 2400 python3 tools/hydra_run.py --accel kvm --smp 2 --shared-host --disk /root/pool/$TAG.qcow2 --log /tmp/$TAG/vm-$name.log --no-cancel --wait 2000 --until 'Powering off|CPU EXCEPTION|KERNEL PANIC'"
    C="linux chroot /ubuntu /usr/bin/bash -c 'curl -s http://10.0.2.2:$PORT/vm-guest.sh -o /tmp/g.sh;echo hydra|sudo -S bash /tmp/g.sh $phase http://10.0.2.2:$PORT 2>&1|grep W25S;echo hydra|sudo -S /sbin/poweroff -f'"
    STEPS=('~150' '%ctrl-alt-f1' '~4' '@hydra' '~2' '@hydra' '~4' "$C")
    ARGS=""
    for a in "${STEPS[@]}"; do ARGS="$ARGS $(printf '%q' "$a")"; done
    echo "== phase $name ($(date +%T))"
    chroot $R /usr/local/bin/vmslot /bin/bash -c "$RUN $ARGS > /tmp/$TAG/harness-$name.txt 2>&1"
    cp $D/vm-$name.log "$OUT/vm-$name.log" 2>/dev/null
    tr -d '\000\r' <"$OUT/vm-$name.log" | grep -a 'W25S' | grep -av 'grep W25S' | sed 's/.*W25S/W25S/' >"$OUT/vm-$name.txt"
    cat "$OUT/vm-$name.txt"
    grep -aE 'CPU EXCEPTION|KERNEL PANIC' "$OUT/vm-$name.log" | head -3
done
if [ "${NO_LOGIN:-0}" != 1 ]; then
    echo "== KDE login (tools/test_session.py login; $(date +%T))"
    # (review 1: the time from KDE's Restart (session_check's "ASKING logoutAndReboot") to the
    # kernel's reset, with the services running: the serial lines stamped as they come)
    (
        exec >$D/restart-times.txt
        tail -n +1 -F $D/session_login.log 2>/dev/null | while IFS= read -r l; do
            case $l in *"ASKING logoutAndReboot"* | *"hydra-logind: restarting"* | *"[power] Restarting"*) echo "$(date +%s.%N) $l" ;; esac
        done
    ) &
    W=$!
    chroot $R /usr/local/bin/vmslot /bin/bash -c "cd $TREE && SESSION_OUT=/tmp/$TAG HYDRA_ISO=/tmp/$TAG/kernel.iso timeout 1500 python3 tools/test_session.py --pool /root/pool/hydrapool.qcow2 --disk /root/pool/$TAG.qcow2 --shared-host --smp 2 login" 2>&1 | tail -25 | tee "$OUT/vm-login.txt"
    sleep 2
    pkill -P $W 2>/dev/null
    kill $W 2>/dev/null
    cp $D/session_login.log "$OUT/vm-session-login.log" 2>/dev/null
    a=$(grep -a 'ASKING logoutAndReboot' $D/restart-times.txt | head -1 | cut -d' ' -f1)
    l=$(grep -a 'hydra-logind: restarting' $D/restart-times.txt | head -1 | cut -d' ' -f1)
    z=$(grep -a '\[power\] Restarting' $D/restart-times.txt | head -1 | cut -d' ' -f1)
    if [ -n "$a" ] && [ -n "$z" ]; then
        echo "W25S restart: $(echo "$z - $a" | bc) s from KDE's Restart to the reset (logind's restart at +$(echo "${l:-$a} - $a" | bc) s)" | tee -a "$OUT/vm-login.txt"
    else
        echo "W25S restart: not timed (lines missing)" | tee -a "$OUT/vm-login.txt"
    fi
fi
