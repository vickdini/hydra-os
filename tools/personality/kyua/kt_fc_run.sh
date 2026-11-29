#!/bin/bash
# kt_fc_run.sh NAME [GAP]: wave13 FC kill tests (WSL, as root): tty_server killed twice GAP
# seconds apart (default 6: within the ladder's 30 s), then lx_proc twice while FreeBSD top
# runs, with kt_fc_load.sh's pty loops. Log: scratch/NAME.log
TREE=$(cd "$(dirname "$0")/.." && pwd)
R=/opt/u2604; NAME=$1; GAP=${2:-6}; PORT=${PORT:-8887}
ST=$R/tmp/os85/stage-$NAME; rm -rf $ST; mkdir -p $ST
cp $TREE/scratch/kt_fc_*.sh $ST/
python3 $TREE/scratch/kyua_srv.py $PORT $ST $ST &
HTTP=$!
U=http://10.0.2.2:$PORT
L="linux chroot /ubuntu /usr/bin/bash -c"
SU="echo hydra | sudo -S bash"
C=("$L 'cd /tmp && curl -fsS -O $U/kt_fc_load.sh -O $U/kt_fc_check.sh && $SU /tmp/kt_fc_load.sh $U'" "~3" "$L '$SU /tmp/kt_fc_check.sh base'")
C+=("service kill tty_server" "~$GAP" "$L '$SU /tmp/kt_fc_check.sh tty1'" "service kill tty_server" "~10" "$L '$SU /tmp/kt_fc_check.sh tty2'" "~15" "$L '$SU /tmp/kt_fc_check.sh tty-later'")
C+=("service kill lx_proc" "~6" "service kill lx_proc" "~10" "$L '$SU /tmp/kt_fc_check.sh proc'" "~15" "$L '$SU /tmp/kt_fc_check.sh end'")
bash $TREE/scratch/quick.sh $NAME 1200 "--prompt hydra:/bin\$ --prompt-timeout 150 --until KT-end-DONE --wait 300" "${C[@]}" > /dev/null
kill $HTTP; rm -rf $ST
tr -d '\000\r' < $TREE/scratch/$NAME.log | grep -aE '^(KT|STARTED)|signal [0-9]+ at|PANIC|EXCEPTION|\[supervisor\].*(restart|kill)|\[tty-server\]|\[restart\]' | head -80
