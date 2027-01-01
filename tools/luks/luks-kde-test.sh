#!/bin/bash
# luks-kde-test.sh: LUKS volumes from the KDE desktop, end to end (wave 31, group 31-S): as
# tools/bitlocker/kde-test.sh, with a LUKS2 stick (Argon2id, FAT) and a LUKS1 partition (NTFS)
# on a second disk, both made in the prep step (tools/luks/luks-kde-check.sh, esp/bin/
# lukskde.chk; password "anaconda"). Dolphin: a wrong password refused, unlock + mount of
# both (the partition also asks polkit for the administrator password), the user writes,
# Safely Remove locks the stick, unplug/replug, unlock again, the file is the same. Runs in
# WSL as root. Output: scratch/lukskde.log, scratch/lukskde-e*.png, KDECHK lines, KDE-TEST OK|FAIL.
R=/opt/u2604
TREE=$(cd "$(dirname "$0")/../.." && pwd)
TAG=$(basename "$TREE" | tr -d -c 'a-z0-9')lukskde
D=$R/tmp/$TAG
mountpoint -q $R/proc || mount -t proc proc $R/proc
for m in sys dev dev/pts; do mountpoint -q $R/$m || mount --bind /$m $R/$m; done
for m in d c e; do mkdir -p $R/mnt/$m; mountpoint -q $R/mnt/$m || mount --bind /mnt/$m $R/mnt/$m; done
rm -rf $D; mkdir -p $D
cp ${ISO:-$TREE/dist/x86_64/kernel.iso} $D/kernel.iso
truncate -s 128M $D/stick.img; echo "label: dos
start=2048, size=204800, type=83" | sfdisk -q $D/stick.img
truncate -s 256M $D/idisk.img; echo "label: gpt
start=2048, size=204800, name=luks-data" | sfdisk -q $D/idisk.img
rm -f $R/root/pool/$TAG.qcow2
chroot $R qemu-img create -q -f qcow2 -F qcow2 -b /root/pool/hydrapool.qcow2 /root/pool/$TAG.qcow2
USB="-qmp unix:/tmp/$TAG/qmp.sock,server,nowait -device qemu-xhci,id=xhci -device usb-tablet,bus=xhci.0,id=utab -drive if=none,id=stk,format=raw,file=/tmp/$TAG/stick.img -device usb-storage,bus=xhci.0,drive=stk,id=stick,removable=on,serial=HYDRALUKS01"
RUN="cd $TREE && HYDRA_ISO=/tmp/$TAG/kernel.iso HYDRA_QEMU_EXTRA='$USB' timeout 2400 python3 tools/hydra_run.py --accel kvm --smp 2 --shared-host --disk /root/pool/$TAG.qcow2 --extra-disk /tmp/$TAG/idisk.img --log /tmp/$TAG/vm.log --no-cancel --wait 40 --until 'Powering off|CPU EXCEPTION|KERNEL PANIC'"
C="linux chroot /ubuntu /usr/bin/bash -c 'echo hydra|sudo -S bash /tmp/lukskde.sh"
SHOT() { echo "!screendump /tmp/$TAG/$1.ppm"; }
STEPS=('~240' '%shift' '~2' '@hydra' '%ret' '~150'
  '%ctrl-alt-f1' '~4' '@hydra' '~2' '@hydra' '~4' '@cp /bin/lukskde.chk /ubuntu/tmp/lukskde.sh' '~3' "@$C prep 2>&1|grep KDECHK'" '~40'
  '%ctrl-alt-f2' '~20' '%alt-f2' '~8' '@dolphin' '~60' "$(SHOT e1)"
  '>click 88 584' '~8' '@wrongpass' '~12' "$(SHOT e2)" '%esc' '~2'
  '>click 88 584' '~8' '@anaconda' '~15' '>click 88 527' '~8' '@anaconda' '~10' '@hydra' '~15' "$(SHOT e3)"
  '%ctrl-alt-f1' '~4' "@$C mounted 2>&1|grep KDECHK'" '~30' '%ctrl-alt-f2' '~5'
  "$(SHOT e4)" '>click 143 584' '~15' "$(SHOT e5)"
  '%ctrl-alt-f1' '~4' "@$C removed 2>&1|grep KDECHK'" '~10' '%ctrl-alt-f2' '~5'
  '?{"execute": "device_del", "arguments": {"id": "stick"}}' '~10'
  "!drive_add 0 if=none,id=stk2,format=raw,file=/tmp/$TAG/stick.img"
  '?{"execute": "device_add", "arguments": {"driver": "usb-storage", "bus": "xhci.0", "drive": "stk2", "id": "stick2", "removable": true, "serial": "HYDRALUKS01"}}' '~20' "$(SHOT e6)"
  '>click 88 584' '~8' '@anaconda' '~15' "$(SHOT e7)"
  '%ctrl-alt-f1' '~4' "@$C replugged 2>&1|grep KDECHK;echo KDE-TEST-END'" '~30' "@linux chroot /ubuntu /usr/bin/bash -c 'echo hydra|sudo -S /sbin/poweroff -f'")
ARGS=""; for a in "${STEPS[@]}"; do ARGS="$ARGS $(printf '%q' "$a")"; done
chroot $R /usr/local/bin/vmslot /bin/bash -c "$RUN $ARGS > /tmp/$TAG/harness.txt 2>&1"
cp $D/vm.log $TREE/scratch/lukskde.log
for f in $D/e*.ppm; do [ -f "$f" ] && python3 $TREE/tools/ppm2png.py $f $TREE/scratch/lukskde-$(basename $f .ppm).png >/dev/null; done
rm -f $R/root/pool/$TAG.qcow2; rm -rf $D
L=$(tr -d '\000\r' < $TREE/scratch/lukskde.log | grep -a 'KDECHK' | sed 's/.*KDECHK/KDECHK/')
echo "$L"
ok=1
echo "$L" | grep -q "LUKSSTICK: .*mounted at '/run/media/hydra/LUKSSTICK'" || ok=0
echo "$L" | grep -q "LUKSDISK: .*mounted at '/run/media/hydra/LUKSDISK'" || ok=0
echo "$L" | grep -q "written as hydra" || ok=0
[ "$(echo "$L" | grep -c ' same$')" = 2 ] || ok=0
echo "$L" | grep -q "after Safely Remove: no stick mapping" || ok=0
echo "$L" | grep -q "LUKSSTICK: .*table key :64:logon:crypt" || ok=0
echo "$L" | grep -q "keyring after lock: 0 " || ok=0
[ $ok = 1 ] && echo "KDE-TEST OK" || echo "KDE-TEST FAIL"
