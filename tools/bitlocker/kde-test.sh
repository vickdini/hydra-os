#!/bin/bash
# kde-test.sh: BitLocker volumes from the KDE desktop, end to end (wave 20, group 20-K). Runs in
# WSL as root (like scratch/suite_kvm.sh), with cryptsetup's BitLocker test images extracted
# in IMAGES (default scratch/src_ref/bitlk-images of this tree). Boots this tree's ISO into KDE
# on a fresh overlay of the pool with:
#   - a USB stick (QEMU xHCI usb-storage): MBR, partition 1 = bitlk-togo-aes-xts-128 (To Go)
#   - a second disk (ATA): GPT, partition 1 = bitlk-aes-xts-128 (an internal BitLocker partition)
# Steps (tools/bitlocker/kde-check.sh is the guest side, esp/bin/kdechk.chk):
#   1. console: fresh FAT / NTFS inside both volumes with one file each (the images' own file
#      systems are unusable, see docs/bitlocker.md)
#   2. Dolphin (KRunner): the stick in Places with a wrong password: Dolphin's error message
#      (screen e2); then the right password: unlocked and mounted; the internal partition the
#      same (the password, then polkit's administrator password: a system device)
#   3. console: udisks2 knows both mounts (CryptoBackingDevice, MountPoints), the files read,
#      a 3 MB file written as the desktop user on both
#   4. Dolphin: the stick's Safely Remove (unmount, lock, power off): its dm device goes
#   5. QEMU: the stick unplugged and plugged in again; Dolphin: unlocked again with the password
#   6. console: the written file is the same on both volumes
# Output: scratch/kdetest.log (serial log), scratch/kdetest-e*.png (screens), KDECHK lines and
# KDE-TEST OK|FAIL. Screen positions are those of a 1280x800 desktop with Dolphin maximised.
# w21-u: an unlocked volume is one Places entry (its cleartext device is hidden, see
# docs/usb-plug-in.md), so the stick stays at the same place; it is removed with its eject
# button (Safely Remove); KDE's automount on plug-in (tools/automount) is turned off for the
# test user in the prep step, the test clicks itself.
R=/opt/u2604
TREE=$(cd "$(dirname "$0")/../.." && pwd)
TAG=$(basename "$TREE" | tr -d -c 'a-z0-9')bitlk
IMG=${IMAGES:-$TREE/scratch/src_ref/bitlk-images}
D=$R/tmp/$TAG
[ -f $IMG/bitlk-togo-aes-xts-128.img ] || { echo "no images in $IMG"; exit 2; }
mountpoint -q $R/proc || mount -t proc proc $R/proc
for m in sys dev dev/pts; do mountpoint -q $R/$m || mount --bind /$m $R/$m; done
for m in d c e; do mkdir -p $R/mnt/$m; mountpoint -q $R/mnt/$m || mount --bind /mnt/$m $R/mnt/$m; done
rm -rf $D; mkdir -p $D
cp ${ISO:-$TREE/dist/x86_64/kernel.iso} $D/kernel.iso
truncate -s 128M $D/stick.img; echo "label: dos
start=2048, size=204800, type=7" | sfdisk -q $D/stick.img
dd if=$IMG/bitlk-togo-aes-xts-128.img of=$D/stick.img bs=1M seek=1 conv=notrunc status=none
truncate -s 256M $D/idisk.img; echo "label: gpt
start=2048, size=204800, type=EBD0A0A2-B9E5-4433-87C0-68B6B72699C7, name=Windows-data" | sfdisk -q $D/idisk.img
dd if=$IMG/bitlk-aes-xts-128.img of=$D/idisk.img bs=1M seek=1 conv=notrunc status=none
rm -f $R/root/pool/$TAG.qcow2
chroot $R qemu-img create -q -f qcow2 -F qcow2 -b /root/pool/hydrapool.qcow2 /root/pool/$TAG.qcow2
USB="-qmp unix:/tmp/$TAG/qmp.sock,server,nowait -device qemu-xhci,id=xhci -device usb-tablet,bus=xhci.0,id=utab -drive if=none,id=stk,format=raw,file=/tmp/$TAG/stick.img -device usb-storage,bus=xhci.0,drive=stk,id=stick,removable=on,serial=HYDRABITLK1"
RUN="cd $TREE && HYDRA_ISO=/tmp/$TAG/kernel.iso HYDRA_QEMU_EXTRA='$USB' timeout 2400 python3 tools/hydra_run.py --accel kvm --smp 2 --shared-host --disk /root/pool/$TAG.qcow2 --extra-disk /tmp/$TAG/idisk.img --log /tmp/$TAG/vm.log --no-cancel --wait 40 --until 'Powering off|CPU EXCEPTION|KERNEL PANIC'"
C="linux chroot /ubuntu /usr/bin/bash -c 'echo hydra|sudo -S bash /tmp/kdechk.sh"
SHOT() { echo "!screendump /tmp/$TAG/$1.ppm"; }
STEPS=('~150' '%shift' '~2' '@hydra' '%ret' '~90'
  '%ctrl-alt-f1' '~4' '@hydra' '~2' '@hydra' '~4' '@cp /bin/kdechk.chk /ubuntu/tmp/kdechk.sh' '~3' "@$C prep 2>&1|grep KDECHK'" '~40'
  '%ctrl-alt-f2' '~20' '%alt-f2' '~8' '@dolphin' '~25' "$(SHOT e1)"
  '>click 88 584' '~8' '@wrongpass' '~12' "$(SHOT e2)" '%esc' '~2'
  '>click 88 584' '~8' '@anaconda' '~15' '>click 88 527' '~8' '@anaconda' '~10' '@hydra' '~15' "$(SHOT e3)"
  '%ctrl-alt-f1' '~4' "@$C mounted 2>&1|grep KDECHK'" '~30' '%ctrl-alt-f2' '~5'
  "$(SHOT e4)" '>click 143 584' '~15' "$(SHOT e5)"
  '%ctrl-alt-f1' '~4' "@$C removed 2>&1|grep KDECHK'" '~10' '%ctrl-alt-f2' '~5'
  '?{"execute": "device_del", "arguments": {"id": "stick"}}' '~10'
  "!drive_add 0 if=none,id=stk2,format=raw,file=/tmp/$TAG/stick.img"
  '?{"execute": "device_add", "arguments": {"driver": "usb-storage", "bus": "xhci.0", "drive": "stk2", "id": "stick2", "removable": true, "serial": "HYDRABITLK1"}}' '~20' "$(SHOT e6)"
  '>click 88 584' '~8' '@anaconda' '~15' "$(SHOT e7)"
  '%ctrl-alt-f1' '~4' "@$C replugged 2>&1|grep KDECHK;echo KDE-TEST-END'" '~30' "@linux chroot /ubuntu /usr/bin/bash -c 'echo hydra|sudo -S /sbin/poweroff -f'")
ARGS=""; for a in "${STEPS[@]}"; do ARGS="$ARGS $(printf '%q' "$a")"; done
chroot $R /usr/local/bin/vmslot /bin/bash -c "$RUN $ARGS > /tmp/$TAG/harness.txt 2>&1"
cp $D/vm.log $TREE/scratch/kdetest.log
for f in $D/e*.ppm; do [ -f "$f" ] && python3 $TREE/tools/ppm2png.py $f $TREE/scratch/kdetest-$(basename $f .ppm).png >/dev/null; done
rm -f $R/root/pool/$TAG.qcow2; rm -rf $D
L=$(tr -d '\000\r' < $TREE/scratch/kdetest.log | grep -a 'KDECHK' | sed 's/.*KDECHK/KDECHK/')
echo "$L"
ok=1
echo "$L" | grep -q "BITLKSTICK: .*mounted at '/run/media/hydra/BITLKSTICK'" || ok=0
echo "$L" | grep -q "BITLKDISK: .*mounted at '/run/media/hydra/BITLKDISK'" || ok=0
echo "$L" | grep -q "written as hydra" || ok=0
[ "$(echo "$L" | grep -c ' same$')" = 2 ] || ok=0
echo "$L" | grep -q "after Safely Remove: no stick mapping" || ok=0
[ $ok = 1 ] && echo "KDE-TEST OK" || echo "KDE-TEST FAIL"
