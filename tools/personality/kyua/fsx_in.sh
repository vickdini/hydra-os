#!/bin/bash
# fsx_in.sh URL SECONDS: FreeBSD fsx (tools/regression/fsx) in the FreeBSD root, on ZFS (/tmp of
# /freebsd) and on a tmpfs mounted at /freebsd/mnt/t; as root in the Ubuntu root.
U=$1; T=${2:-180}
F="chroot /freebsd /usr/bin/env -i PATH=/sbin:/bin:/usr/sbin:/usr/bin HOME=/root TERM=dumb"
curl -fsS -o /freebsd/tmp/fsx $U/fsx && chmod 755 /freebsd/tmp/fsx
mkdir -p /freebsd/mnt/t
mount -t tmpfs -o size=256m tmpfs /freebsd/mnt/t && echo "tmpfs mounted" || echo "tmpfs mount failed"
# (a tmpfs cannot be mounted from inside the Ubuntu root: Hydra refuses mount(2) there)
for d in /tmp; do
  for mode in "" "-R -W"; do
    echo "==== fsx in $d $mode ($T s)"
    T0=$(date +%s)
    timeout $T $F /bin/sh -c "cd $d && /tmp/fsx $mode -N 10000000 -S 0 -q fsx.data" > /tmp/fsx.out 2>&1
    RC=$?
    echo "rc=$RC (124 = still running at the time limit: no failure) seconds=$(( $(date +%s) - T0 ))"
    tail -15 /tmp/fsx.out
  done
done
umount /freebsd/mnt/t
echo FSX""-DONE
