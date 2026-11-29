#!/bin/bash
# kt_run.sh NAME svc|fetch : kill tests with FreeBSD programs running (WSL, as root).
#  svc:   vfs_server, lx_proc, tty_server, lx_ipc, lx_net killed twice each (6 s apart) while
#         kt_load.sh's FreeBSD sh loop, top, tail -f, kqloop and a pty loop run.
#  fetch: lx_net then net_server killed twice each during FreeBSD fetch of a slow 1 MiB/s download.
# Env: ISO (default this tree's dist ISO), PORT (8887). Log: scratch/NAME.log
TREE=$(cd "$(dirname "$0")/.." && pwd)
R=/opt/u2604; NAME=$1; MODE=$2; PORT=${PORT:-8887}
ST=$R/tmp/os83/stage-$NAME; rm -rf $ST; mkdir -p $ST
cp $TREE/scratch/kt_*.sh $R/tmp/os83/bin/kqloop $ST/
python3 $TREE/scratch/kyua_srv.py $PORT $ST $ST &
HTTP=$!
U=http://10.0.2.2:$PORT
L="linux chroot /ubuntu /usr/bin/bash -c"
SU="echo hydra | sudo -S bash"
if [ "$MODE" = svc ]; then
  C=("$L 'cd /tmp && curl -fsS -O $U/kt_load.sh -O $U/kt_check.sh && $SU /tmp/kt_load.sh $U'" "~3" "$L '$SU /tmp/kt_check.sh base'")
  for S in vfs_server lx_proc tty_server lx_ipc lx_net; do
    C+=("service kill $S" "~6" "service kill $S" "~10" "$L '$SU /tmp/kt_check.sh $S'" "~15" "$L '$SU /tmp/kt_check.sh $S-later'")
  done
  C+=("~5" "$L '$SU /tmp/kt_check.sh end'")
  UNTIL=KT-end-DONE
else
  C=("$L 'cd /tmp && curl -fsS -O $U/kt_fetch.sh -O $U/kt_fstat.sh && $SU /tmp/kt_fetch.sh $U a ${MB_A:-100}'" "~4" "$L '$SU /tmp/kt_fstat.sh a'"
     "service kill lx_net" "~8" "$L '$SU /tmp/kt_fstat.sh a'" "service kill lx_net" "~8" "$L '$SU /tmp/kt_fstat.sh a'" "~15" "$L '$SU /tmp/kt_fstat.sh a'"
     "~20" "$L '$SU /tmp/kt_fetch.sh $U b ${MB_B:-100}'" "~4" "$L '$SU /tmp/kt_fstat.sh b'"
     "service kill net_server" "~8" "$L '$SU /tmp/kt_fstat.sh b'" "service kill net_server" "~8" "$L '$SU /tmp/kt_fstat.sh b'" "~15" "$L '$SU /tmp/kt_fstat.sh b'"
     "~20" "$L '$SU /tmp/kt_fetch.sh $U c 8'" "~15" "$L '$SU /tmp/kt_fstat.sh c'" "$L '$SU /tmp/kt_fstat.sh a; $SU /tmp/kt_fstat.sh b; echo KT\"\"-FIN'")
  UNTIL=KT-FIN
fi
bash $TREE/scratch/quick.sh $NAME 1500 "--prompt hydra:/bin\$ --prompt-timeout 150 --until $UNTIL --wait 300" "${C[@]}" > /dev/null
kill $HTTP; rm -rf $ST
tr -d '\000\r' < $TREE/scratch/$NAME.log | grep -aE '^(KT|FST|FETCH|STARTED)|signal [0-9]+ at|PANIC|EXCEPTION|\[supervisor\].*(restart|kill)' | head -150
