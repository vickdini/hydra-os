#!/bin/bash
# VM test of containers step 1 (w26-k; docs/containers-step1.md): boots Hydra in QEMU
# (KVM in WSL, the Hydra shell, user network) on qcow2 overlays of the pool and runs one
# phase of tests/containers/vm-guest.sh per boot in the Ubuntu root:
#   base     installs docker.io (tools/services/install-services.sh docker, plus nftables
#            and fuse-overlayfs-free tools) into a BASE overlay that later phases use as
#            their backing file; kept between runs (DOCKER_BASE=0 rebuilds it)
#   units    the netns/veth/bridge, nftables and overlayfs unit tests (no docker needed)
#   docker   containerd + dockerd, docker pull/run hello-world, busybox wget (timed)
#   runc     runc run of a minimal bundle 12 times (no Docker; timed)
#   all      units then docker in one boot
# Run as root in WSL with the tree built (dist/x86_64/kernel.iso):
#   bash tests/containers/vm-docker.sh [PHASE...]      (default: base-if-missing all)
# Results: scratch/w26k/vm-PHASE.txt (the W26K lines) and scratch/w26k/vm-PHASE.log.
# Every phase but base runs on a fresh overlay of BASE that is deleted afterwards; the pool
# itself is never booted or written. One VM at a time (vmslot).
R=/opt/u2604
TREE=$(cd "$(dirname "$0")/../.." && pwd)
TAG=os152ctr
D=$R/tmp/$TAG
PORT=${PORT:-18952}
OUT=$TREE/scratch/w26k
BASE=/root/pool/$TAG-base.qcow2
RUNOV=/root/pool/$TAG-run.qcow2
mkdir -p "$OUT"
[ $# -gt 0 ] || set -- all
mountpoint -q $R/proc || mount -t proc proc $R/proc
for m in sys dev dev/pts; do mountpoint -q $R/$m || mount --bind /$m $R/$m; done
for m in e; do mkdir -p $R/mnt/$m; mountpoint -q $R/mnt/$m || mount --bind /mnt/$m $R/mnt/$m; done
mkdir -p $D/www
cp "$TREE/dist/x86_64/kernel.iso" $D/kernel.iso
cp "$TREE/tests/containers/vm-guest.sh" "$TREE/tools/services/install-services.sh" $D/www/
head -c 1048576 /dev/urandom > $D/www/big.bin
cp "$TREE"/tests/containers/*.sh "$TREE"/tests/containers/*.nft $D/www/ 2>/dev/null
# the small static test helpers built by tests/containers/build.sh (if any)
cp "$TREE"/tests/containers/bin/* $D/www/ 2>/dev/null
chroot $R bash -c "cd /tmp/$TAG/www && exec python3 -m http.server $PORT --bind 127.0.0.1" >$D/http.log 2>&1 &
HTTP=$!
trap 'kill $HTTP 2>/dev/null; [ "${KEEP_OVERLAY:-0}" = 1 ] || rm -f $R$RUNOV; rm -rf $D' EXIT
if [ "${DOCKER_BASE:-1}" = 0 ]; then rm -f $R$BASE; fi
if [ ! -e $R$BASE ] && [ "$1" != base ]; then set -- base "$@"; fi
for name in "$@"; do
    phase=${name%%:*}
    name=${name//:/-}
    if [ "$phase" = base ]; then
        rm -f $R$BASE
        chroot $R qemu-img create -q -f qcow2 -F qcow2 -b /root/pool/hydrapool.qcow2 $BASE
        DISK=$BASE
    else
        [ "${KEEP_OVERLAY:-0}" = 1 ] && [ -e $R$RUNOV ] ||
            { rm -f $R$RUNOV; chroot $R qemu-img create -q -f qcow2 -F qcow2 -b $BASE $RUNOV; }
        DISK=$RUNOV
    fi
    RUN="cd $TREE && HYDRA_ISO=/tmp/$TAG/kernel.iso timeout ${VM_TIMEOUT:-3000} python3 tools/hydra_run.py --accel kvm --smp ${SMP:-2} --mem ${MEM:-6G} --shared-host --disk $DISK --log /tmp/$TAG/vm-$name.log --wait ${VM_WAIT:-2800} --until 'Powering off|CPU EXCEPTION|KERNEL PANIC'"
    C="linux chroot /ubuntu /usr/bin/bash -c 'curl -s http://10.0.2.2:$PORT/vm-guest.sh -o /tmp/g.sh;echo hydra|sudo -S bash /tmp/g.sh $phase http://10.0.2.2:$PORT 2>&1|grep --line-buffered W26K;echo hydra|sudo -S bash -c \"sync;/sbin/poweroff -f\"'"
    echo "== phase $name ($(date +%T))"
    t0=$(date +%s)
    chroot $R /usr/local/bin/vmslot /bin/bash -c "$RUN $(printf '%q' "$C") > /tmp/$TAG/harness-$name.txt 2>&1"
    cp $D/vm-$name.log "$OUT/vm-$name.log" 2>/dev/null
    tr -d '\000\r' <"$OUT/vm-$name.log" | grep -a 'W26K' | grep -av 'grep --line-buffered W26K' | sed 's/.*W26K/W26K/' >"$OUT/vm-$name.txt"
    cat "$OUT/vm-$name.txt"
    echo "W26K-HOST phase $name took $(($(date +%s) - t0)) s" | tee -a "$OUT/vm-$name.txt"
    grep -aE 'CPU EXCEPTION|KERNEL PANIC' "$OUT/vm-$name.log" | head -3
done
