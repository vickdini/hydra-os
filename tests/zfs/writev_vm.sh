#!/bin/bash
# w27-f: vectored writes (AHCI NCQ) keep the data: boot 1 writes 300 files with fsync each
# (random sizes 1-200 KiB) and records their sha256, boot 2 (same overlay) checks them.
# Root in WSL with the tree built: bash tests/zfs/writev_vm.sh (HX: harness options, default
# --disk-bus ahci; logs scratch/wv1.log, scratch/wv2.log; pass: WV-ALL-OK). The script is
# tests/zfs/writev_files.py, typed in base64 (hydra-shell lines: no quotes inside).
R=/opt/u2604
TREE=$(cd "$(dirname "$0")/../.." && pwd)
HX=${HX:---disk-bus ahci}
mountpoint -q $R/proc || mount -t proc proc $R/proc
for m in sys dev dev/pts; do mountpoint -q $R/$m || mount --bind /$m $R/$m; done
mkdir -p $R/mnt/e; mountpoint -q $R/mnt/e || mount --bind /mnt/e $R/mnt/e
mkdir -p $R/tmp/osm; cp $TREE/dist/x86_64/kernel.iso $R/tmp/osm/kernel-wv.iso
OV=/root/pool/os157-wv.qcow2
W="echo $(base64 -w0 "$TREE/tests/zfs/writev_files.py") | base64 -d > /tmp/wv.py; python3 /tmp/wv.py"
C1="linux chroot /ubuntu /usr/bin/bash -c '$W; echo hydra|sudo -S bash -c \"sync;/sbin/poweroff -f\"'"
C2="linux chroot /ubuntu /usr/bin/bash -c 'sha256sum -c --quiet /var/tmp/wv/sums && echo WV-ALL-OK; echo WV\"\"-END'"
timeout 1200 chroot $R /usr/local/bin/vmslot /bin/bash -c "cd $TREE && export HYDRA_ISO=/tmp/osm/kernel-wv.iso && rm -f $OV && qemu-img create -q -f qcow2 -F qcow2 -b /root/pool/hydrapool.qcow2 $OV && \
 timeout 500 python3 tools/hydra_run.py --shared-host --smp 2 --accel kvm --disk $OV --log /tmp/osm/wv1.log --boot-wait 240 --wait 400 --until 'Powering off' $HX $(printf '%q ' "~15" "$C1") > /dev/null 2>&1; \
 timeout 500 python3 tools/hydra_run.py --shared-host --smp 2 --accel kvm --disk $OV --log /tmp/osm/wv2.log --boot-wait 240 --wait 300 --until '\nWV-END' $HX $(printf '%q ' "~15" "$C2") > /dev/null 2>&1"
rm -f $R$OV $R/tmp/osm/kernel-wv.iso
cp $R/tmp/osm/wv1.log $R/tmp/osm/wv2.log $TREE/scratch/
tr -d '\000\r' < $TREE/scratch/wv1.log | grep -aE "WV-WRITTEN|zfs-server\] commits|ahci-driver\] .*(queued|vectored|NCQ)|EXCEPTION|PANIC" | head
tr -d '\000\r' < $TREE/scratch/wv2.log | grep -aE "WV-ALL-OK|FAILED|WARNING|EXCEPTION|PANIC" | head
