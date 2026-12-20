#!/bin/bash
# vm-test.sh: systemd user units, small device files and the donation notification in KDE
# (wave 22, group 22-S). Runs in WSL as root (like scratch/suite_kvm.sh): boots this tree's
# ISO into KDE on a fresh overlay of the pool (deleted afterwards). Guest side: vm-check.sh,
# fetched over QEMU's user network.
#   1. console at the greeter: tools/kde-donate/install-no-donate.sh, two test units in
#      ~hydra/.config/systemd/user (w22s-simple enabled), apt installs onedrive
#   2. SDDM login: w22s-simple runs (started at login), status output, Restart=on-failure,
#      `systemctl --user enable --now onedrive` (never signed in), journalctl --user -u, the
#      donation module not loaded, /proc/bus/input/devices, PCI config, prctl, IN_OPEN,
#      oom_score_adj (screen s1)
#   3. logout: the units stop; 4. login again: the enabled units run again (screen s2)
# Output: scratch/sdtest.log (serial log), scratch/sdtest-s*.png, SDCHK lines and
# SD-TEST OK|FAIL.
R=/opt/u2604
TREE=$(cd "$(dirname "$0")/../.." && pwd)
TAG=$(basename "$TREE" | tr -d -c 'a-z0-9')sd
D=$R/tmp/$TAG
PORT=${PORT:-18935}
mountpoint -q $R/proc || mount -t proc proc $R/proc
for m in sys dev dev/pts; do mountpoint -q $R/$m || mount --bind /$m $R/$m; done
for m in d c e; do mkdir -p $R/mnt/$m; mountpoint -q $R/mnt/$m || mount --bind /mnt/$m $R/mnt/$m; done
rm -rf $D; mkdir -p $D/www
cp ${ISO:-$TREE/dist/x86_64/kernel.iso} $D/kernel.iso
cp $TREE/tools/kde-donate/install-no-donate.sh $TREE/tests/hydra-systemd-user/{vm-check.sh,w22s-simple.service,w22s-crash.service} $D/www/
rm -f $R/root/pool/$TAG.qcow2
chroot $R qemu-img create -q -f qcow2 -F qcow2 -b /root/pool/hydrapool.qcow2 /root/pool/$TAG.qcow2
chroot $R bash -c "cd /tmp/$TAG/www && exec python3 -m http.server $PORT --bind 127.0.0.1" > $D/http.log 2>&1 &
HTTP=$!
RUN="cd $TREE && HYDRA_ISO=/tmp/$TAG/kernel.iso timeout 2400 python3 tools/hydra_run.py --accel kvm --smp 2 --shared-host --disk /root/pool/$TAG.qcow2 --log /tmp/$TAG/vm.log --no-cancel --wait 40 --until 'Powering off|CPU EXCEPTION|KERNEL PANIC'"
C="linux chroot /ubuntu /usr/bin/bash -c 'curl -s http://10.0.2.2:$PORT/vm-check.sh -o /tmp/sc.sh;echo hydra|sudo -S bash /tmp/sc.sh"
SHOT() { echo "!screendump /tmp/$TAG/$1.ppm"; }
LOGIN=('%ctrl-alt-f2' '~6' '%shift' '~2' '@hydra' '%ret' '~110')
STEPS=('~150' '%ctrl-alt-f1' '~4' '@hydra' '~2' '@hydra' '~4'
  "@$C install $PORT 2>&1|grep SDCHK'" '~150'
  "${LOGIN[@]}" "$(SHOT s1)"
  '%ctrl-alt-f1' '~4' "@$C session $PORT 2>&1|grep SDCHK'" '~90'
  "@$C code $PORT 2>&1|grep SDCHK'" '~480'
  "@$C logout $PORT 2>&1|grep SDCHK'" '~40'
  "@$C loggedout $PORT 2>&1|grep SDCHK'" '~10'
  "${LOGIN[@]}" "$(SHOT s2)"
  '%ctrl-alt-f1' '~4' "@$C relogin $PORT 2>&1|grep SDCHK'" '~25'
  "@linux chroot /ubuntu /usr/bin/bash -c 'echo hydra|sudo -S /sbin/poweroff -f'")
# CODE_ONLY=1: only VS Code's messages (the zygote's OOM scores, prctl, pcilib)
if [ "${CODE_ONLY:-0}" = 1 ]; then
  STEPS=('~150' '%ctrl-alt-f1' '~4' '@hydra' '~2' '@hydra' '~4'
    "@$C install $PORT 2>&1|grep SDCHK'" '~150' "@$C codeprep $PORT 2>&1|grep SDCHK'" '~300'
    "${LOGIN[@]}" '%ctrl-alt-f1' '~4' "@$C code $PORT 2>&1|grep SDCHK'" '~100'
    "@linux chroot /ubuntu /usr/bin/bash -c 'echo hydra|sudo -S /sbin/poweroff -f'")
fi
ARGS=""; for a in "${STEPS[@]}"; do ARGS="$ARGS $(printf '%q' "$a")"; done
chroot $R /usr/local/bin/vmslot /bin/bash -c "$RUN $ARGS > /tmp/$TAG/harness.txt 2>&1"
kill $HTTP 2>/dev/null
cp $D/vm.log $TREE/scratch/sdtest.log
for f in $D/[sc]*.ppm; do [ -f "$f" ] && chroot $R python3 $TREE/tools/ppm2png.py /tmp/$TAG/$(basename $f) $TREE/scratch/sdtest-$(basename $f .ppm).png >/dev/null; done
rm -f $R/root/pool/$TAG.qcow2; rm -rf $D
L=$(tr -d '\000\r' < $TREE/scratch/sdtest.log | grep -a 'SDCHK' | grep -av "grep SDCHK" | sed 's/.*SDCHK/SDCHK/')
echo "$L"
ok=1
if [ "${CODE_ONLY:-0}" = 1 ]; then
  echo "$L" | grep -q "code OOM: 0" && echo "$L" | grep -q "code prctl: 0" && echo "$L" | grep -q "code pcilib: 0" && echo "$L" | grep -q "code log lines: [1-9][0-9]" && echo "SD-CODE OK" || echo "SD-CODE FAIL"
  exit 0
fi
chk() { echo "$L" | grep -q -- "$1" || { echo "missing: $1"; ok=0; }; }
chk "donate install: HYDRA-NO-DONATE OK"
chk "simple active: active"
chk "onedrive as sddm: 0"
chk "crash: count 3 state active restarts 2"
chk "onedrive: \(active\|activating\|failed\) enabled"
chk "kded donate loaded: 0"
chk "input| N: Name=\"AT Translated Set 2 keyboard\""
chk "input| H: Handlers=sysrq kbd event0 leds"
chk "pci config .*: 64 444"
chk "prctl ptracer: 0 0"
chk "inotify IN_OPEN file: /tmp/w22s-open.txt OPEN"
chk "dir: /tmp/ OPEN w22s-open.txt"
echo "$L" | grep "users file after logout" | grep -q 1000 && { echo "user 1000 still has a session"; ok=0; }
chk "unit processes after logout: simple 0 onedrive 0"
chk "relogin simple: active enabled.* processes 1"
chk "simple log| .*Stopped W22S test unit started at login"
chk "oom creat(2): True 0 3 100"
chk "pci config .*0000:00:02.0/config: 64 444"
chk "user lspci: .*00:02.0 VGA compatible controller .*Flags:"
chk "after disable: inactive .*processes 0"
[ $ok = 1 ] && echo "SD-TEST OK" || echo "SD-TEST FAIL"
