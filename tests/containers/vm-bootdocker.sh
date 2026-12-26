#!/bin/bash
# w28-f VM test: Docker right after a boot with the system manager (the desktop's boot, as the
# NUC's). Needs the docker base overlay of tests/containers/vm-docker.sh (made first when
# missing: `vm-docker.sh base`). Boots a fresh overlay of it BOOTS times (default 2: the first
# boot after the install, then a reboot) into the desktop, logs in on the console and runs
# tests/containers/bootdocker.sh as root. One VM at a time (vmslot); the run overlay is
# deleted at the end. Run as root in WSL with the tree built (dist/x86_64/kernel.iso):
#   bash tests/containers/vm-bootdocker.sh
# Results: scratch/w28/bootdocker-N.log (serial) and the BOOTDOCKER lines.
R=/opt/u2604
TREE=$(cd "$(dirname "$0")/../.." && pwd)
TAG=${TAG:-$(basename "$TREE" | tr -d -c "a-z0-9")ctr}
D=$R/tmp/${TAG}boot
PORT=${PORT:-18953}
OUT=$TREE/scratch/w28
BASE=/root/pool/$TAG-base.qcow2
RUNOV=/root/pool/$TAG-boot.qcow2
mkdir -p "$OUT"
mountpoint -q $R/proc || mount -t proc proc $R/proc
for m in sys dev dev/pts; do mountpoint -q $R/$m || mount --bind /$m $R/$m; done
mkdir -p $R/mnt/e; mountpoint -q $R/mnt/e || mount --bind /mnt/e $R/mnt/e
[ -e $R$BASE ] || TAG=$TAG bash "$TREE/tests/containers/vm-docker.sh" base || exit 1
rm -rf $D
mkdir -p $D/www
cp "$TREE/dist/x86_64/kernel.iso" $D/kernel.iso
cp "$TREE/tests/containers/vm-guest.sh" "$TREE/tests/containers/bootdocker.sh" "$TREE/tools/services/install-services.sh" $D/www/
: > $D/www/w27c.env
chroot $R bash -c "cd /tmp/${TAG}boot/www && exec python3 -m http.server $PORT --bind 127.0.0.1" >$D/http.log 2>&1 &
HTTP=$!
trap 'kill $HTTP 2>/dev/null; [ "${KEEP_OVERLAY:-0}" = 1 ] || rm -f $R$RUNOV; rm -rf $D' EXIT
[ "${KEEP_OVERLAY:-0}" = 1 ] && [ -e $R$RUNOV ] || { rm -f $R$RUNOV; chroot $R qemu-img create -q -f qcow2 -F qcow2 -b $BASE $RUNOV; }
# (/tmp/install-services.sh is fetched as root: an older copy there from the base's set-up
# belongs to root and a user's curl could not replace it)
# (PRE: a command run as root in the first boot before its check, e.g. the tree's
# install-services.sh docker: the later boots start with what it wrote)
PRE1=${PRE:-true}
# (PRE_FILE: a script run as root the same way, for commands with quotes or $: fetched as
# /tmp/pre.sh)
if [ -n "${PRE_FILE:-}" ]; then
    cp "$PRE_FILE" $D/www/pre.sh
    PRE1="curl -sf http://10.0.2.2:$PORT/pre.sh -o /tmp/pre.sh; bash /tmp/pre.sh 2>&1 | sed s/^/XPRE:/"
fi
# (PRE2_FILE: the same for the second boot, e.g. a check of what boot 1 installed)
PRE2=true
if [ -n "${PRE2_FILE:-}" ]; then
    cp "$PRE2_FILE" $D/www/pre2.sh
    PRE2="curl -sf http://10.0.2.2:$PORT/pre2.sh -o /tmp/pre2.sh; bash /tmp/pre2.sh 2>&1 | sed s/^/XPRE2:/"
fi
for n in $(seq 1 ${BOOTS:-2}); do
    PRE=$PRE1
    [ $n = 1 ] || PRE=true
    [ $n = 2 ] && PRE=$PRE2
    RUN="cd $TREE && HYDRA_ISO=/tmp/${TAG}boot/kernel.iso timeout 2400 python3 tools/hydra_run.py --accel kvm --smp ${SMP:-2} --mem ${MEM:-6G} --shared-host --disk $RUNOV --log /tmp/${TAG}boot/vm-$n.log --no-cancel --wait 2000 --until 'Powering off|CPU EXCEPTION|KERNEL PANIC'"
    C="linux chroot /ubuntu /usr/bin/bash -c 'curl -s http://10.0.2.2:$PORT/vm-guest.sh -o /tmp/g.sh;echo hydra|sudo -S curl -sf http://10.0.2.2:$PORT/install-services.sh -o /tmp/install-services.sh;echo hydra|sudo -S bash -c \"$PRE\" 2>&1|tail -12;echo hydra|sudo -S bash /tmp/g.sh bootdocker http://10.0.2.2:$PORT 2>&1|grep --line-buffered BOOTDOCKER;echo hydra|sudo -S bash -c \"sync;/sbin/poweroff -f\"'"
    STEPS=('~150' '%ctrl-alt-f1' '~4' '@hydra' '~2' '@hydra' '~4' "$C")
    ARGS=""
    for a in "${STEPS[@]}"; do ARGS="$ARGS $(printf '%q' "$a")"; done
    echo "== boot $n ($(date +%T))"
    chroot $R /usr/local/bin/vmslot /bin/bash -c "$RUN $ARGS > /tmp/${TAG}boot/harness-$n.txt 2>&1"
    cp $D/vm-$n.log "$OUT/bootdocker-$n.log" 2>/dev/null
    tr -d '\000\r' <"$OUT/bootdocker-$n.log" | grep -a 'BOOTDOCKER' | grep -av 'grep --line-buffered' | sed 's/.*BOOTDOCKER/BOOTDOCKER/' | tee "$OUT/bootdocker-$n.txt"
    grep -aE 'CPU EXCEPTION|KERNEL PANIC' "$OUT/bootdocker-$n.log" | head -3
    # (review 1: the exit status says whether every boot passed)
    grep -q '^BOOTDOCKER PASS' "$OUT/bootdocker-$n.txt" || { echo "VM-BOOTDOCKER: boot $n did not pass"; bad=1; }
done
[ "${bad:-0}" = 0 ] && echo "VM-BOOTDOCKER PASS" || { echo "VM-BOOTDOCKER FAIL"; exit 1; }
