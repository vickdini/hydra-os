#!/bin/bash
# kyua_area.sh NAME AREA... : FreeBSD kyua for the given areas in one overlay VM (WSL, as root):
#   wsl -d Ubuntu-20.04 -u root -e bash /mnt/e/os-83/scratch/kyua_area.sh k1 lib/libc sys/kqueue
# AREA = a directory under /usr/tests (lib/libc, bin/sh, usr.bin/grep, ...) or bin-rest (bin
# without sh). Results (kyua-AREA.out = the per-test lines, .sum = counts + time, .rep = kyua
# report --verbose of failed/broken) land in scratch/kyua/NAME/. Env: ISO (default: this tree's
# dist ISO), KYUA_TO (per area, s, default 2400), VM_TO (whole VM, s, default 4800), PORT (8883).
TREE=$(cd "$(dirname "$0")/.." && pwd)
R=/opt/u2604
NAME=$1; shift
PORT=${PORT:-8883}
ST=$R/tmp/os83/stage-$NAME; OUT=$R/tmp/os83/out-$NAME
rm -rf $ST $OUT; mkdir -p $ST $OUT
cp $TREE/scratch/kyua_in.sh $ST/; cp /opt/g11dl/freebsd-15.1/tests.txz $ST/
python3 $TREE/scratch/kyua_srv.py $PORT $ST $OUT &
HTTP=$!
U=http://10.0.2.2:$PORT
VM_TO=${VM_TO:-4800}
bash $TREE/scratch/quick.sh kyua-$NAME $VM_TO "--until KYUA-ALL-DONE --wait $((VM_TO-400))" \
  "linux chroot /ubuntu /usr/bin/bash -c 'cd /tmp && curl -fsS -O $U/kyua_in.sh && echo hydra | sudo -S env KYUA_TO=${KYUA_TO:-2400} bash /tmp/kyua_in.sh $U $*'" > /dev/null
kill $HTTP
mkdir -p $TREE/scratch/kyua/$NAME; cp $OUT/* $TREE/scratch/kyua/$NAME/ 2>/dev/null
mv $TREE/scratch/kyua-$NAME.log $TREE/scratch/kyua-$NAME.harness.txt $TREE/scratch/kyua/$NAME/ 2>/dev/null
rm -rf $ST $OUT
for s in $TREE/scratch/kyua/$NAME/*.sum; do tr '\n' ' ' < $s; echo; done
tr -d '\000\r' < $TREE/scratch/kyua/$NAME/kyua-$NAME.log | grep -aE 'PANIC|CPU EXCEPTION|signal [0-9]+ at' | head
