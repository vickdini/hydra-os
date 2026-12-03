#!/bin/bash
# Grows a Hydra pool image by 16 GiB and installs FreeBSD's Wine (wine-devel) in its /freebsd.
# Lead-run (wave 13, 13-C), as root in WSL, with no VM using the image:
#
#   bash tools/personality/grow-pool-for-wine.sh /root/pool/hydrapool.qcow2 [ISO]
#
# POOL is the image's path inside the QEMU root /opt/u2604 (qcow2; an overlay works too: its
# own virtual size grows, the backing image is not touched). ISO: the Hydra ISO to boot
# (default: this tree's dist/x86_64/kernel.iso). GROW (environment, default 16G) is the growth.
#
# How: `qemu-img resize` makes the virtual disk larger; at the next import zfs-server grows the
# pool to the whole device by itself (spa.rs `adjust`: a new, larger allocation bitmap in the
# space gained, written before the label that points to it, so a crash leaves the old pool
# intact; "[+] OpenZFS: the pool grew from X MiB to Y MiB"). Hydra's pool is the whole disk in
# the VM images (no partition table), so there is no partition to grow and no `zpool online
# -e` step. One boot then runs `pkg install -y wine-devel` in /freebsd over QEMU's user
# network (814 MiB of downloads, 5.2 GiB installed, about 136 packages) and checks that
# /freebsd/usr/local/bin/wine exists (the "Wine (FreeBSD)" Open-with entry appears once it
# does: its TryExec).
#
# FreeBSD 15's second repository (FreeBSD-ports-kmods: kernel modules, of no use under Hydra) stops
# `pkg bootstrap` with an error; the script turns it off in /usr/local/etc/pkg/repos first.
#
# Make a backup first (the script refuses to run without BACKUP_DONE=1 for the main pool).
set -u
R=/opt/u2604
TREE=$(cd "$(dirname "$0")/../.." && pwd)
POOL=${1:?usage: grow-pool-for-wine.sh POOL.qcow2 [ISO]}
ISO=${2:-$TREE/dist/x86_64/kernel.iso}
GROW=${GROW:-16G}
TAG=grow$$
say() { echo "[grow-pool] $*"; }
[ -f "$R$POOL" ] || { say "no image $R$POOL"; exit 1; }
case "$POOL" in */hydrapool.qcow2) [ "${BACKUP_DONE:-0}" = 1 ] || { say "the main pool: back it up first, then run with BACKUP_DONE=1"; exit 1; } ;; esac
if command -v fuser >/dev/null && fuser "$R$POOL" >/dev/null 2>&1; then say "$POOL is in use (a VM runs on it)"; exit 1; fi
if pgrep -x qemu-system-x86_64 >/dev/null && ps -eo args | grep -v grep | grep -q -- "$POOL"; then say "a QEMU process names $POOL"; exit 1; fi
mountpoint -q $R/proc || mount -t proc proc $R/proc
for m in sys dev dev/pts; do mountpoint -q $R/$m || mount --bind /$m $R/$m; done
# (this tree inside the QEMU root, for hydra_run.py)
case "$TREE" in /mnt/?/*) m=${TREE:0:6}; mkdir -p $R$m; mountpoint -q $R$m || mount --bind $m $R$m ;; esac
mkdir -p $R/tmp/$TAG
cp "$ISO" $R/tmp/$TAG/kernel.iso
t0=$(date +%s)
before=$(chroot $R qemu-img info "$POOL" | grep -E "virtual size|disk size" | tr '\n' ' ')
say "before: $before"
chroot $R qemu-img resize "$POOL" +"$GROW" || { say "resize failed"; exit 1; }
say "resized: $(chroot $R qemu-img info "$POOL" | grep 'virtual size')"
# One boot: the import grows the pool; then the package
# (one command: hydra-shell loses what is typed while a command runs; root through sudo in the
# Ubuntu root, where /freebsd is the FreeBSD root and the `freebsd` wrapper runs pkg as root)
cmds=(
  "linux chroot /ubuntu /usr/bin/bash -c 'df -h /freebsd; ls -la /freebsd/usr/local/bin/wine 2>&1; echo hydra | sudo -S bash -c \"mkdir -p /freebsd/usr/local/etc/pkg/repos; echo FreeBSD-ports-kmods: { enabled: no } > /freebsd/usr/local/etc/pkg/repos/hydra-no-kmods.conf; ASSUME_ALWAYS_YES=yes /usr/local/bin/freebsd pkg install -y wine-devel > /tmp/pkg-wine.log 2>&1; echo PKG-RC=\\\$?; tail -3 /tmp/pkg-wine.log; ls -la /freebsd/usr/local/bin/wine; du -sh /freebsd/usr/local; df -h /freebsd; sync\"; echo POST\"\"CHECK'"
)
CMDS=""; for c in "${cmds[@]}"; do CMDS="$CMDS $(printf '%q' "$c")"; done
SLOT=; [ -x $R/usr/local/bin/vmslot ] && SLOT=/usr/local/bin/vmslot   # (the shared VM slots, when there)
chroot $R $SLOT /bin/bash -c "cd /tmp/$TAG && cp $TREE/tools/hydra_run.py . 2>/dev/null; HYDRA_ISO=/tmp/$TAG/kernel.iso timeout 7200 python3 /tmp/$TAG/hydra_run.py --accel kvm --smp 2 --shared-host --disk $POOL --log /tmp/$TAG/grow.log --boot-wait 300 --wait 5400 --until 'POSTCHECK' $CMDS > /tmp/$TAG/harness.txt 2>&1; echo harness rc=\$?"
t1=$(date +%s)
L=$R/tmp/$TAG/grow.log
tr -d '\000\r' < $L | grep -a -E "pool grew|PKG-RC|/usr/local/bin/wine|Avail|hydrapool|PRECHECK|POSTCHECK|out of space|[0-9.]+G[[:space:]]+/usr/local" | grep -v "echo " | head -30
after=$(chroot $R qemu-img info "$POOL" | grep -E "virtual size|disk size" | tr '\n' ' ')
say "after: $after"
say "time: $((t1 - t0)) s (resize + boot + pkg install)"
if tr -d '\000\r' < $L | grep -aq "PKG-RC=0" && tr -d '\000\r' < $L | grep -aq "^[-l]r.x.*/freebsd/usr/local/bin/wine"; then
  say "OK: wine-devel installed; the log is $L"
  rc=0
else
  say "FAILED: see $L (the image keeps its new size; the pool grew at the import)"
  rc=1
fi
rm -f $R/tmp/$TAG/kernel.iso
exit $rc
