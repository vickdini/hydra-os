#!/bin/bash
# kde-plug-test.sh: USB sticks on plug-in, end to end in KDE (wave 21, group 21-U). Runs in
# WSL as root (like scratch/suite_kvm.sh), with cryptsetup's BitLocker test images in IMAGES
# (default /opt/u2604/root/w21u: bitlk-togo-aes-cbc-128.img, the To Go format of the user's
# stick). Boots this tree's ISO into KDE on a fresh overlay of the pool with:
#   - an internal second disk (ATA): GPT, a FAT partition INTERNALFS (must never be mounted)
#   - a BitLocker To Go stick (QEMU xHCI usb-storage, AES-CBC), attached at boot only to
#     put a fresh FAT inside it, then unplugged before the login
# Steps (tools/automount/plug-check.sh is the guest side, fetched over QEMU's user network):
#   1. console at the greeter: tools/automount/install-automount.sh as the deploy runs it,
#      the stick's FAT made; the stick unplugged; SDDM login (kded and the autostart helper
#      start as on the NUC)
#   2. a plain FAT stick plugged in (QMP): mounted, Dolphin opens on it (screen p1)
#   3. the BitLocker stick plugged in: the unlock dialog comes up by itself (screen p2); the
#      password typed: unlocked, mounted, Dolphin opens on it, Places lists the stick once
#      (screen p3; the cleartext device has HintIgnore)
#   4. the stick's eject in Dolphin's Places panel (screen p4): unmounted, locked and (w23-u)
#      powered off: no USB disk left
#   5. automounting switched off (AutomountEnabled=false, the module reloaded as at a login):
#      the plain stick plugged in again is not mounted and opens nothing (screen p5)
#   6. the installer keeps an admin's own file (install and --remove)
#   7. the internal disk was never mounted
# Output: scratch/plugtest.log (serial log), scratch/plugtest-p*.png, PLUGCHK lines and
# PLUG-TEST OK|FAIL. Screen positions are those of a 1280x800 desktop.
R=/opt/u2604
TREE=$(cd "$(dirname "$0")/../.." && pwd)
TAG=$(basename "$TREE" | tr -d -c 'a-z0-9')plug
IMG=${IMAGES:-$R/root/w21u}
D=$R/tmp/$TAG
PORT=${PORT:-18931}
[ -f $IMG/bitlk-togo-aes-cbc-128.img ] || { echo "no images in $IMG"; exit 2; }
mountpoint -q $R/proc || mount -t proc proc $R/proc
for m in sys dev dev/pts; do mountpoint -q $R/$m || mount --bind /$m $R/$m; done
for m in d c e; do mkdir -p $R/mnt/$m; mountpoint -q $R/mnt/$m || mount --bind /mnt/$m $R/mnt/$m; done
rm -rf $D; mkdir -p $D/www
cp ${ISO:-$TREE/dist/x86_64/kernel.iso} $D/kernel.iso
cp $TREE/tools/automount/hydra-media-open $TREE/tools/automount/install-automount.sh $TREE/tools/automount/plug-check.sh $D/www/
# w23-u: the Ubuntu package eject (udisks2's Eject runs it), from the build root
mkdir -p $R/tmp/$TAG.deb && chroot $R bash -c "cd /tmp/$TAG.deb && apt-get download eject" >/dev/null 2>&1
cp $R/tmp/$TAG.deb/eject_*.deb $D/www/eject.deb 2>/dev/null; rm -rf $R/tmp/$TAG.deb
truncate -s 128M $D/bitlk.img; echo "label: dos
start=2048, size=204800, type=7" | chroot $R sfdisk -q /tmp/$TAG/bitlk.img
dd if=$IMG/bitlk-togo-aes-cbc-128.img of=$D/bitlk.img bs=1M seek=1 conv=notrunc status=none
truncate -s 128M $D/fat.img; echo "label: dos
start=2048, type=c" | chroot $R sfdisk -q /tmp/$TAG/fat.img
chroot $R mkfs.vfat --offset 2048 -n PLAINSTICK /tmp/$TAG/fat.img 130048 >/dev/null
echo "hello from a plain stick" > $D/hello-plain.txt; chroot $R mcopy -i /tmp/$TAG/fat.img@@1M /tmp/$TAG/hello-plain.txt ::
truncate -s 256M $D/idisk.img; echo "label: gpt
start=2048, size=204800, type=EBD0A0A2-B9E5-4433-87C0-68B6B72699C7, name=Data" | chroot $R sfdisk -q /tmp/$TAG/idisk.img
chroot $R mkfs.vfat --offset 2048 -n INTERNALFS /tmp/$TAG/idisk.img 102400 >/dev/null
rm -f $R/root/pool/$TAG.qcow2
chroot $R qemu-img create -q -f qcow2 -F qcow2 -b /root/pool/hydrapool.qcow2 /root/pool/$TAG.qcow2
chroot $R bash -c "cd /tmp/$TAG/www && exec python3 -m http.server $PORT --bind 127.0.0.1" > $D/http.log 2>&1 &
HTTP=$!
USB="-device qemu-xhci,id=xhci -device usb-tablet,bus=xhci.0,id=utab -drive if=none,id=stk0,format=raw,file=/tmp/$TAG/bitlk.img -device usb-storage,bus=xhci.0,drive=stk0,id=stick0,removable=on,serial=HYDRABITLK1"
RUN="cd $TREE && HYDRA_ISO=/tmp/$TAG/kernel.iso HYDRA_QEMU_EXTRA='$USB' timeout 2400 python3 tools/hydra_run.py --accel kvm --smp 2 --shared-host --disk /root/pool/$TAG.qcow2 --extra-disk /tmp/$TAG/idisk.img --log /tmp/$TAG/vm.log --no-cancel --wait 40 --until 'Powering off|CPU EXCEPTION|KERNEL PANIC'"
C="linux chroot /ubuntu /usr/bin/bash -c 'curl -s http://10.0.2.2:$PORT/plug-check.sh -o /tmp/pc.sh;echo hydra|sudo -S bash /tmp/pc.sh"
SHOT() { echo "!screendump /tmp/$TAG/$1.ppm"; }
PLUG() { echo '?{"execute": "device_add", "arguments": {"driver": "usb-storage", "bus": "xhci.0", "drive": "'$1'", "id": "'$2'", "removable": true, "serial": "'$3'"}}'; }
STEPS=('~150' '%ctrl-alt-f1' '~4' '@hydra' '~2' '@hydra' '~4'
  "@$C install $PORT 2>&1|grep PLUGCHK'" '~25' "@$C prep 2>&1|grep PLUGCHK'" '~40'
  '?{"execute": "device_del", "arguments": {"id": "stick0"}}' '~8'
  '%ctrl-alt-f2' '~6' '%shift' '~2' '@hydra' '%ret' '~100'
  '%ctrl-alt-f1' '~4' '@hydra' '~2' '@hydra' '~4' "@$C session 2>&1|grep PLUGCHK'" '~10' '%ctrl-alt-f2' '~6'
  "!drive_add 0 if=none,id=fat1,format=raw,file=/tmp/$TAG/fat.img" "$(PLUG fat1 fatstick HYDRAFAT0001)" '~35' "$(SHOT p1)"
  '%ctrl-alt-f1' '~4' "@$C plain 2>&1|grep PLUGCHK'" '~15' '?{"execute": "device_del", "arguments": {"id": "fatstick"}}' '~5' '%ctrl-alt-f2' '~6'
  "!drive_add 0 if=none,id=stk1,format=raw,file=/tmp/$TAG/bitlk.img" "$(PLUG stk1 stick1 HYDRABITLK1)" '~25' "$(SHOT p2)"
  '>click 675 407' '~2' '@anaconda' '%ret' '~35' "$(SHOT p3)"
  '%ctrl-alt-f1' '~4' "@$C bitlk 2>&1|grep PLUGCHK'" '~12' '%ctrl-alt-f2' '~6'
  '>click 143 583' '~20' "$(SHOT p4)"
  '%ctrl-alt-f1' '~4' "@$C ejected 2>&1|grep PLUGCHK'" '~10' "@$C disable 2>&1|grep PLUGCHK'" '~15' '%ctrl-alt-f2' '~6'
  "!drive_add 0 if=none,id=fat2,format=raw,file=/tmp/$TAG/fat.img" "$(PLUG fat2 fatstick2 HYDRAFAT0001)" '~35' "$(SHOT p5)"
  '%ctrl-alt-f1' '~4' "@$C off 2>&1|grep PLUGCHK'" '~8' "@$C installer 2>&1|grep PLUGCHK'" '~15' "@$C final 2>&1|grep PLUGCHK'" '~12'
  "@linux chroot /ubuntu /usr/bin/bash -c 'echo hydra|sudo -S /sbin/poweroff -f'")
ARGS=""; for a in "${STEPS[@]}"; do ARGS="$ARGS $(printf '%q' "$a")"; done
chroot $R /usr/local/bin/vmslot /bin/bash -c "$RUN $ARGS > /tmp/$TAG/harness.txt 2>&1"
kill $HTTP 2>/dev/null
cp $D/vm.log $TREE/scratch/plugtest.log
for f in $D/p*.ppm; do [ -f "$f" ] && chroot $R python3 $TREE/tools/ppm2png.py /tmp/$TAG/$(basename $f) $TREE/scratch/plugtest-$(basename $f .ppm).png >/dev/null; done
rm -f $R/root/pool/$TAG.qcow2; rm -rf $D
L=$(tr -d '\000\r' < $TREE/scratch/plugtest.log | grep -a 'PLUGCHK' | grep -av "grep PLUGCHK" | sed 's/.*PLUGCHK/PLUGCHK/')
echo "$L"
ok=1
chk() { echo "$L" | grep -q "$1" || { echo "missing: $1"; ok=0; }; }
chk "install: HYDRA-AUTOMOUNT OK"
chk "automounter loaded: 1"
chk "helper running: [1-9]"
chk "plain mounted: 1"
chk "plain file: hello from a plain stick"
chk "file manager on it: [1-9]"
chk "unlocked: /dev/[a-z/-]*[^ ]* backing /org/freedesktop/UDisks2/block_devices/sd[a-z]1 mounted at '/run/media/hydra/BITLKSTICK'"
chk "cleartext HintIgnore: *true"
chk "bitlk file: hello from a BitLocker To Go stick"
chk "after eject: mounted 0, mappings ''"
chk "after eject: USB disks 0"
chk "after eject: udisks objects of the stick: 0"
chk "switched off: automounter loaded 0"
chk "off: plain mounted 0, file manager 0"
chk "installer kept on install: 1"
chk "installer: HYDRA-AUTOMOUNT OK (removed)"
chk "installer after remove: admin file 1, ours 0, kded5rc block 0"
[ "$(echo "$L" | grep -c 'file manager on it: [1-9]')" = 2 ] || { echo "the file manager did not open twice"; ok=0; }
echo "$L" | grep "internal mounted" | grep -qv "internal mounted: 0" && { echo "the internal disk was mounted"; ok=0; }
[ "$(echo "$L" | grep -c 'internal mounted: 0')" = 3 ] || { echo "internal disk checks missing"; ok=0; }
[ $ok = 1 ] && echo "PLUG-TEST OK" || echo "PLUG-TEST FAIL"
