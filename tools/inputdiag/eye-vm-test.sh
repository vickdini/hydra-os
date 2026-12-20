#!/bin/bash
# eye-vm-test.sh: the password field's eye button in the VM (w22-e, tools/inputdiag). Runs in
# WSL as root (like scratch/suite_kvm.sh). Boots this tree's ISO into KDE on a fresh overlay of
# the pool (USB tablet, 1280x800), opens KDE's password dialog (kdialog --password, the
# KPasswordDialog of the unlock dialog) from the Hydra console as the desktop user, types "abc" (key by key: a typed line ends with Enter), moves the pointer into the
# text, then onto the eye, clicks it (the text must show), clicks again (dots again); the same
# with the X11 client (QT_QPA_PLATFORM=xcb, through Xwayland). Screens: scratch/eyetest-*.png.
# Prints EYE-TEST OK|FAIL. Screen positions are those of the 1280x800 desktop.
R=/opt/u2604
TREE=$(cd "$(dirname "$0")/../.." && pwd)
TAG=$(basename "$TREE" | tr -d -c 'a-z0-9')eye
D=$R/tmp/$TAG
mountpoint -q $R/proc || mount -t proc proc $R/proc
for m in sys dev dev/pts; do mountpoint -q $R/$m || mount --bind /$m $R/$m; done
for m in d c e; do mkdir -p $R/mnt/$m; mountpoint -q $R/mnt/$m || mount --bind /mnt/$m $R/mnt/$m; done
rm -rf $D; mkdir -p $D
cp ${ISO:-$TREE/dist/x86_64/kernel.iso} $D/kernel.iso
rm -f $R/root/pool/$TAG.qcow2
chroot $R qemu-img create -q -f qcow2 -F qcow2 -b /root/pool/hydrapool.qcow2 /root/pool/$TAG.qcow2
USB="-qmp unix:/tmp/$TAG/qmp.sock,server,nowait -device qemu-xhci,id=xhci -device usb-tablet,bus=xhci.0,id=utab"
RUN="cd $TREE && HYDRA_ISO=/tmp/$TAG/kernel.iso HYDRA_QEMU_EXTRA='$USB' timeout 1800 python3 tools/hydra_run.py --accel kvm --smp 2 --shared-host --disk /root/pool/$TAG.qcow2 --log /tmp/$TAG/vm.log --no-cancel --wait 40 --until 'Powering off|CPU EXCEPTION|KERNEL PANIC'"
SHOT() { echo "!screendump /tmp/$TAG/$1.ppm"; }
# one dialog: $1 = name prefix, $2 = environment for kdialog, $3 $4 = the eye's centre (the
# X11 dialog is placed elsewhere); started from the Hydra console
# as the desktop user (KRunner's first start is slow and its matches race the typing); QEMU
# types the long line for about a minute while the steps go on, hence the wait
DLG() {
  printf '%s\n' '%ctrl-alt-f1' '~4' "@linux chroot /ubuntu /usr/bin/bash -c 'env \$(xargs -0 -n1 < /proc/\$(pgrep -x plasmashell)/environ | grep -E \"^(WAYLAND|XDG|DISPLAY|XAUTH|DBUS|QT_|KDE|HOME|LANG)\") $2 kdialog --password test >/dev/null 2>/tmp/eye-$1.err'" '%ret' '~75' '%ctrl-alt-f2' '~15' \
    '%a' '%b' '%c' '~2' ">move $(($3 - 223)) $4" '~2' "$(SHOT $1-0)" \
    ">move $3 $4" '~2' "$(SHOT $1-1)" ">click $3 $4" '~2' "$(SHOT $1-2)" ">click $3 $4" '~2' "$(SHOT $1-3)" '%esc' '~4' '%ctrl-alt-f1' '~3' "@linux chroot /ubuntu /usr/bin/cat /tmp/eye-$1.err" '%ret' '~3' '%ctrl-alt-f2' '~5'
}
mapfile -t A < <(DLG w QT_QPA_PLATFORM=wayland 823 420)
mapfile -t B < <(DLG x QT_QPA_PLATFORM=xcb 813 367)
STEPS=('~150' '%shift' '~2' '@hydra' '%ret' '~120' '>click 982 716' '~5' '%ctrl-alt-f1' '~4' '@hydra' '~2' '@hydra' '~4' '%ctrl-alt-f2' '~10' "${A[@]}" "${B[@]}"
  '%ctrl-alt-f1' '~4' "linux chroot /ubuntu /usr/bin/bash -c 'echo hydra|sudo -S /sbin/poweroff -f'")
ARGS=""; for a in "${STEPS[@]}"; do ARGS="$ARGS $(printf '%q' "$a")"; done
chroot $R /usr/local/bin/vmslot /bin/bash -c "$RUN $ARGS > /tmp/$TAG/harness.txt 2>&1"
cp $D/vm.log $TREE/scratch/eyetest.log
for f in $D/*.ppm; do [ -f "$f" ] && python3 $TREE/tools/ppm2png.py $f $TREE/scratch/eyetest-$(basename $f .ppm).png >/dev/null; done
rm -f $R/root/pool/$TAG.qcow2
python3 $TREE/tools/inputdiag/eye_check.py $D w:823:420 x:813:367
rm -rf $D
