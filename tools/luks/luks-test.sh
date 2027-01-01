#!/bin/bash
# w31-s: LUKS, dm-crypt speed and TRIM in a Hydra VM (root in WSL, like scratch/suite_kvm.sh):
#   bash tools/luks/luks-test.sh [aes|noaes] [PARTS]
# Boots this tree's ISO to the Hydra shell on a fresh overlay of the pool with a 640 MiB second
# AHCI disk (TRIM: discard=unmap, so a discarded range becomes a hole in the image and reads
# zeros) and a 64 MiB USB stick (usb-storage, UNMAP), and runs tools/luks/luks-check.sh
# (esp/bin/lukschk.chk) as root in the Ubuntu chroot: PARTS "all" (default) or any of luks,
# speed, trim. "noaes" starts the VM's CPU without AES-NI (-cpu host,-aes): the software AES,
# for the speed before. Output: scratch/lukstest-VARIANT.log (serial log) and the LUKSCHK lines.
R=/opt/u2604
TREE=$(cd "$(dirname "$0")/../.." && pwd)
VAR=${1:-aes}; PARTS=${2:-all}
TAG=$(basename "$TREE" | tr -d -c 'a-z0-9')luks
D=$R/tmp/$TAG
mountpoint -q $R/proc || mount -t proc proc $R/proc
for m in sys dev dev/pts; do mountpoint -q $R/$m || mount --bind /$m $R/$m; done
for m in d c e; do mkdir -p $R/mnt/$m; mountpoint -q $R/mnt/$m || mount --bind /mnt/$m $R/mnt/$m; done
[ -f $TREE/esp/bin/lukschk.chk ] || cp $TREE/tools/luks/luks-check.sh $TREE/esp/bin/lukschk.chk
rm -rf $D; mkdir -p $D
cp ${ISO:-$TREE/dist/x86_64/kernel.iso} $D/kernel.iso
truncate -s 640M $D/idisk.img
printf 'label: gpt\nsize=200MiB, name=luks2-argon\nsize=64MiB, name=luks2-pbkdf2\nsize=64MiB, name=luks1-xts\nsize=64MiB, name=luks1-cbc\nsize=64MiB, name=trim\nsize=160MiB, name=speed\n' | sfdisk -q $D/idisk.img
truncate -s 64M $D/stick.img
rm -f $R/root/pool/$TAG.qcow2
chroot $R qemu-img create -q -f qcow2 -F qcow2 -b /root/pool/hydrapool.qcow2 /root/pool/$TAG.qcow2
CPU=""; [ "$VAR" = noaes ] && CPU="-cpu host,-aes"
EXTRA="$CPU -drive file=/tmp/$TAG/idisk.img,format=raw,if=none,id=ld,discard=unmap -device ide-hd,drive=ld,bus=ahci.1,discard_granularity=512,model=HYDRA-LUKS-DISK -device qemu-xhci,id=xhci -drive if=none,id=stk,format=raw,file=/tmp/$TAG/stick.img,discard=unmap -device usb-storage,bus=xhci.0,drive=stk,id=stick,discard_granularity=4096,serial=HYDRALUKS1"
RUN="cd $TREE && HYDRA_ISO=/tmp/$TAG/kernel.iso HYDRA_QEMU_EXTRA='$EXTRA' timeout 1800 python3 tools/hydra_run.py --accel kvm --smp 2 --shared-host --disk-bus ahci --disk /root/pool/$TAG.qcow2 --log /tmp/$TAG/vm.log --wait 1500 --until 'LUKSCHK (PASSED|FAILED)|CPU EXCEPTION|KERNEL PANIC'"
# (DM=1: the suite's dm.elf first, on the test disk before luks-check.sh formats it)
PRE=""; [ -n "$DM" ] && PRE="cd /tmp;cat dm.elf>dm;chmod 755 dm;echo hydra|sudo -S ./dm>dm.out 2>&1;echo \"LUKSDM rc=\$?\";grep -a FAIL dm.out;"
STEPS=("cp /bin/lukschk.chk /ubuntu/tmp/lukschk.sh" "cp /bin/dm.elf /ubuntu/tmp/dm.elf" "linux chroot /ubuntu /usr/bin/bash -c '${PRE}echo hydra|sudo -S bash /tmp/lukschk.sh $PARTS'")
ARGS=""; for a in "${STEPS[@]}"; do ARGS="$ARGS $(printf '%q' "$a")"; done
chroot $R /usr/local/bin/vmslot /bin/bash -c "$RUN $ARGS > /tmp/$TAG/harness.txt 2>&1"
cp $D/harness.txt $TREE/scratch/lukstest-$VAR.harness.txt
cp $D/vm.log $TREE/scratch/lukstest-$VAR.log || tail -20 $D/harness.txt
echo "images after the run (allocated / size): disk $(du -k $D/idisk.img | cut -f1) KiB / 655360 KiB, stick $(du -k $D/stick.img | cut -f1) KiB / 65536 KiB"
rm -f $R/root/pool/$TAG.qcow2; rm -rf $D
tr -d '\000\r' < $TREE/scratch/lukstest-$VAR.log | grep -a -E 'LUKSCHK|LUKSDM|FAIL|\[dm\]|\[disks\]|TRIM|UNMAP|CPU EXCEPTION|PANIC' | grep -av 'lukschk.sh' | sed 's/.*LUKSCHK/LUKSCHK/'
