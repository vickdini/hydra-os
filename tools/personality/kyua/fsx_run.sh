#!/bin/bash
# fsx_run.sh NAME SECONDS: FreeBSD fsx on ZFS and on tmpfs (scratch/fsx_in.sh) in one overlay VM.
TREE=$(cd "$(dirname "$0")/.." && pwd)
R=/opt/u2604; NAME=$1; T=${2:-180}; PORT=${PORT:-8888}
ST=$R/tmp/os83/stage-$NAME; rm -rf $ST; mkdir -p $ST
cp $TREE/scratch/fsx_in.sh $R/tmp/os83/bin/fsx $ST/
python3 $TREE/scratch/kyua_srv.py $PORT $ST $ST &
HTTP=$!
U=http://10.0.2.2:$PORT
bash $TREE/scratch/quick.sh $NAME $((T * 4 + 600)) "--until FSX-DONE --wait $((T * 4 + 200))" \
  "linux chroot /ubuntu /usr/bin/bash -c 'cd /tmp && curl -fsS -O $U/fsx_in.sh && echo hydra | sudo -S bash /tmp/fsx_in.sh $U $T'" > /dev/null
kill $HTTP; rm -rf $ST
tr -d '\000\r' < $TREE/scratch/$NAME.log | sed -n '/tmpfs mount/,/FSX-DONE/p' | grep -av 'e1000\|net-server\|ata-driver\|^$' | head -100
