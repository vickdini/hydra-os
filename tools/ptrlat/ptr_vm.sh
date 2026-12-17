#!/bin/bash
# 17-D: boots this tree's ISO into KDE on an overlay of the pool, NUC-like (4 CPUs, 1920x1080),
# control mode (steps as $D/ctl/*.cmd), a second QMP socket $D/qmp.sock for tools/ptrlat/ptrmove.py.
#   wsl -d Ubuntu-20.04 -u root -e bash $TREE/tools/ptrlat/ptr_vm.sh NAME [SMP] [RES]
R=/opt/u2604
TREE=$(cd "$(dirname "$0")/../.." && pwd)
NAME=${1:-ptr}; SMP=${2:-4}; RES=${3:-1920x1080}
XR=${RES%x*}; YR=${RES#*x}
D=$R/tmp/os119ptr; DI=/tmp/os119ptr
mountpoint -q $R/proc || mount -t proc proc $R/proc
for m in sys dev dev/pts; do mountpoint -q $R/$m || mount --bind /$m $R/$m; done
mkdir -p $D/ctl $D/tree/tools
rm -f $D/ctl/* $D/qmp.sock
cp $TREE/dist/x86_64/kernel.iso $D/kernel.iso
cp $TREE/tools/hydra_run.py $TREE/tools/ppm2png.py $D/tree/tools/
EXTRA="-qmp unix:$DI/qmp.sock,server,nowait -global VGA.xres=$XR -global VGA.yres=$YR ${PTR_EXTRA:-}"
exec chroot $R /usr/local/bin/vmslot /bin/bash -c "rm -f /root/pool/os119ptr.qcow2 && qemu-img create -q -f qcow2 -F qcow2 -b /root/pool/hydrapool.qcow2 /root/pool/os119ptr.qcow2 && cd $DI/tree && HYDRA_QEMU_EXTRA='$EXTRA' HYDRA_ISO=$DI/kernel.iso timeout 5400 python3 tools/hydra_run.py --accel kvm --smp $SMP --shared-host --disk /root/pool/os119ptr.qcow2 --log $DI/$NAME.log --no-cancel --boot-wait 300 --wait 1800 --screen $RES --control $DI/ctl > $DI/$NAME.harness.txt 2>&1; rm -f /root/pool/os119ptr.qcow2; echo VM-END"
