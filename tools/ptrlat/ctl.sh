#!/bin/bash
# ctl.sh STEP... (wave 17, 17-D): drops the steps as a control file for ptr_vm.sh's VM and waits until done
D=/opt/u2604/tmp/os119ptr/ctl
n=$(date +%s%N)
printf '%s\n' "$@" > $D/$n.tmp && mv $D/$n.tmp $D/$n.cmd
while [ ! -f $D/$n.done ]; do sleep 0.3; done
cat $D/$n.out 2>/dev/null
