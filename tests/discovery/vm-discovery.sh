#!/bin/bash
# VM test of network discovery (w27-m; docs/net-discovery.md): multicast DNS both ways
# (avahi-browse, getent hosts NAME.local, the other side resolving the VM's name), CUPS
# finding an IPP Everywhere printer by DNS-SD and printing to it, and all of that again after
# net-server was killed and restarted under the running cupsd and avahi-daemon.
#
# QEMU's user network carries no multicast between the guest and the host, so the VM's card
# is on a tap device in a network namespace of WSL (w27m: 10.27.0.1/24, no route out) where
# tests/discovery/peer.py plays the LAN (DHCP, mDNS responder and querier, HTTP) and
# CUPS' ippeveprinter (extracted from Ubuntu's cups-ipp-utils into PEERDIR, DNS-SD off: the
# peer announces it) is the printer. Phases (one boot each):
#   base   installs the printing packages (tools/printing/install-printing.sh) into a BASE
#          overlay of the pool, on the user network; kept between runs (DISC_BASE=0 rebuilds)
#   disc   on a fresh overlay of BASE, on the tap: vm-guest.sh disc1, the harness kills
#          net_server, vm-guest.sh disc2
#   quick  disc1 only (debugging)
# Run as root in WSL with the tree built (dist/x86_64/kernel.iso):
#   bash tests/discovery/vm-discovery.sh [PHASE...]      (default: base-if-missing disc)
# Results: scratch/w27m/vm-PHASE.txt (the W27M lines), vm-PHASE.log, peer.log, spool/.
# The pool itself is never booted or written. One VM at a time (vmslot).
R=/opt/u2604
TREE=$(cd "$(dirname "$0")/../.." && pwd)
TAG=$(basename "$TREE" | tr -d -c 'a-z0-9')disc
D=$R/tmp/$TAG
PORT=${PORT:-18955}
OUT=$TREE/scratch/w27m
BASE=/root/pool/$TAG-base.qcow2
RUNOV=/root/pool/$TAG-run.qcow2
NS=w27m
TAP=t27
PEERDIR=${PEERDIR:-/root/w27m/peer}
mkdir -p "$OUT"
[ $# -gt 0 ] || set -- disc
mountpoint -q $R/proc || mount -t proc proc $R/proc
for m in sys dev dev/pts; do mountpoint -q $R/$m || mount --bind /$m $R/$m; done
for m in e; do mkdir -p $R/mnt/$m; mountpoint -q $R/mnt/$m || mount --bind /mnt/$m $R/mnt/$m; done
mkdir -p $D/www $D/spool
# The printer: ippeveprinter from Ubuntu's cups-ipp-utils, unpacked (not installed) once
if [ ! -x $R$PEERDIR/usr/sbin/ippeveprinter ]; then
    chroot $R bash -c "cd /tmp/$TAG && apt-get download cups-ipp-utils >/dev/null && mkdir -p $PEERDIR && dpkg-deb -x cups-ipp-utils_*.deb $PEERDIR && rm -f cups-ipp-utils_*.deb" ||
        { echo "W27M-HOST cannot unpack cups-ipp-utils into $PEERDIR"; exit 1; }
fi
cp "$TREE/dist/x86_64/kernel.iso" $D/kernel.iso
cp "$TREE/tests/discovery/vm-guest.sh" "$TREE/tests/discovery/peer.py" "$TREE/tools/printing/install-printing.sh" $D/www/
PIDS=""
cleanup() {
    for p in $PIDS; do kill $p 2>/dev/null; done
    sleep 1
    for p in $PIDS; do kill -9 $p 2>/dev/null; done
    ip netns pids $NS 2>/dev/null | xargs -r kill -9 2>/dev/null
    [ -s $D/dbus.pid ] && kill $(cat $D/dbus.pid) 2>/dev/null
    ip netns del $NS 2>/dev/null
    [ "${KEEP_OVERLAY:-0}" = 1 ] || rm -f $R$RUNOV
    cp $D/peer.log "$OUT/" 2>/dev/null
    rm -rf "$OUT/spool"; cp -r $D/spool "$OUT/spool" 2>/dev/null
    rm -rf $D
}
trap cleanup EXIT
if [ "${DISC_BASE:-1}" = 0 ]; then rm -f $R$BASE; fi
if [ ! -e $R$BASE ] && [ "$1" != base ]; then set -- base "$@"; fi
UNTIL="--until 'Powering off|CPU EXCEPTION|KERNEL PANIC'"
for name in "$@"; do
    phase=${name%%:*}
    t0=$(date +%s)
    echo "== phase $name ($(date +%T))"
    if [ "$phase" = base ]; then
        rm -f $R$BASE
        chroot $R qemu-img create -q -f qcow2 -F qcow2 -b /root/pool/hydrapool.qcow2 $BASE
        chroot $R bash -c "cd /tmp/$TAG/www && exec python3 -m http.server $PORT --bind 127.0.0.1" >$D/http.log 2>&1 &
        PIDS="$PIDS $!"
        for i in $(seq 1 20); do chroot $R curl -sf -o /dev/null http://127.0.0.1:$PORT/vm-guest.sh && break; sleep 0.5; done
        chroot $R curl -sf -o /dev/null http://127.0.0.1:$PORT/vm-guest.sh || { echo "W27M-HOST the HTTP server on $PORT does not answer: $(tail -3 $D/http.log)"; exit 1; }
        RUN="cd $TREE && HYDRA_ISO=/tmp/$TAG/kernel.iso timeout ${VM_TIMEOUT:-3000} python3 tools/hydra_run.py --accel kvm --smp ${SMP:-2} --mem ${MEM:-4G} --shared-host --disk $BASE --log /tmp/$TAG/vm-$name.log --wait ${VM_WAIT:-2800} $UNTIL"
        C="linux chroot /ubuntu /usr/bin/bash -c 'curl -s http://10.0.2.2:$PORT/vm-guest.sh -o /tmp/g.sh;echo hydra|sudo -S bash /tmp/g.sh base http://10.0.2.2:$PORT 2>&1|grep --line-buffered W27M;echo hydra|sudo -S bash -c \"sync;/sbin/poweroff -f\"'"
        chroot $R /usr/local/bin/vmslot /bin/bash -c "$RUN $(printf '%q' "$C") > /tmp/$TAG/harness-$name.txt 2>&1"
    else
        rm -f $R$RUNOV
        chroot $R qemu-img create -q -f qcow2 -F qcow2 -b $BASE $RUNOV
        # The LAN: a namespace with the tap, the peer and the printer
        ip netns del $NS 2>/dev/null
        ip netns add $NS
        ip -n $NS link set lo up
        ip -n $NS tuntap add dev $TAP mode tap
        ip -n $NS addr add 10.27.0.1/24 dev $TAP
        ip -n $NS link set $TAP up
        ip -n $NS route add 224.0.0.0/4 dev $TAP
        ip netns exec $NS chroot $R python3 /tmp/$TAG/www/peer.py --dir /tmp/$TAG/www --port $PORT --log /tmp/$TAG/peer.log --forward 8631 >$D/peer.out 2>&1 &
        PIDS="$PIDS $!"
        # (ippeveprinter wants an Avahi client even with -r off: a private bus with no
        # avahi-daemon on it is enough; the peer announces the printer)
        chroot $R dbus-daemon --session --fork --address=unix:path=/tmp/$TAG/bus --print-pid >$D/dbus.pid
        sleep 0.5
        # (with -r off ippeveprinter listens on the loopback only, the peer carries
        # 10.27.0.1:8631 there; its -n name must resolve: a hosts file of its own, bound over
        # the chroot's in a private mount namespace only)
        printf '127.0.0.1 peer27.local localhost\n::1 peer27.local\n' >$D/hosts
        ip netns exec $NS unshare -m --propagation private sh -c "mount --bind $D/hosts $R/etc/hosts && exec chroot $R env DBUS_SYSTEM_BUS_ADDRESS=unix:path=/tmp/$TAG/bus $PEERDIR/usr/sbin/ippeveprinter -r off -p 8631 -n peer27.local -d /tmp/$TAG/spool -k -M W27 -m 'Test Printer' -f application/pdf,image/pwg-raster,image/jpeg 'W27 Test Printer'" >$D/ippeveprinter.log 2>&1 &
        PIDS="$PIDS $!"
        sleep 2
        RUN="cd $TREE && HYDRA_ISO=/tmp/$TAG/kernel.iso timeout ${VM_TIMEOUT:-1500} python3 tools/hydra_run.py --accel kvm --smp ${SMP:-2} --mem ${MEM:-4G} --shared-host --tap $TAP --disk $RUNOV --log /tmp/$TAG/vm-$name.log --wait ${VM_WAIT:-1300} --prompt 'hydra:/bin\$' --prompt-timeout 600 $UNTIL"
        G="for i in \$(seq 1 60);do curl -sf http://10.27.0.1:$PORT/vm-guest.sh -o /tmp/g.sh&&break;sleep 1;done;echo hydra|sudo -S bash /tmp/g.sh"
        C1="linux chroot /ubuntu /usr/bin/bash -c '$G disc1 http://10.27.0.1:$PORT 2>&1|grep --line-buffered W27M'"
        C2="@linux chroot /ubuntu /usr/bin/bash -c '$G disc2 http://10.27.0.1:$PORT 2>&1|grep --line-buffered W27M;echo hydra|sudo -S bash -c \"sync;/sbin/poweroff -f\"'"
        if [ "$phase" = quick ]; then
            # (disc1 only, then off: for debugging)
            C1="linux chroot /ubuntu /usr/bin/bash -c '$G disc1 http://10.27.0.1:$PORT 2>&1|grep --line-buffered W27M;echo hydra|sudo -S bash -c \"sync;/sbin/poweroff -f\"'"
            ip netns exec $NS chroot $R /usr/local/bin/vmslot /bin/bash -c "$RUN 'cd /bin' 'cp /bin/mcast.elf /ubuntu/tmp/mcast.elf' $(printf '%q' "$C1") > /tmp/$TAG/harness-$name.txt 2>&1"
        else
            ip netns exec $NS chroot $R /usr/local/bin/vmslot /bin/bash -c "$RUN 'cd /bin' 'cp /bin/mcast.elf /ubuntu/tmp/mcast.elf' $(printf '%q' "$C1") 'service kill net_server' '~25' $(printf '%q' "$C2") > /tmp/$TAG/harness-$name.txt 2>&1"
        fi
        cp $D/ippeveprinter.log "$OUT/" 2>/dev/null
    fi
    cp $D/vm-$name.log "$OUT/vm-$name.log" 2>/dev/null
    cp $D/harness-$name.txt "$OUT/harness-$name.txt" 2>/dev/null
    tr -d '\000\r' <"$OUT/vm-$name.log" | grep -a 'W27M' | grep -av 'grep --line-buffered W27M' | sed 's/.*W27M/W27M/' >"$OUT/vm-$name.txt"
    tr -d '\000\r' <"$OUT/vm-$name.log" | grep -a '\[lx-net\] net-server restarted' | head -3 >>"$OUT/vm-$name.txt"
    cat "$OUT/vm-$name.txt"
    echo "W27M-HOST phase $name took $(($(date +%s) - t0)) s" | tee -a "$OUT/vm-$name.txt"
    grep -aE 'CPU EXCEPTION|KERNEL PANIC' "$OUT/vm-$name.log" | head -3
done
echo "W27M-HOST spool: $(ls $D/spool 2>/dev/null | tr '\n' ' ')"
