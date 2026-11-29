#!/bin/bash
# kt_fstat.sh LABEL: progress of a kt_fetch.sh download
D=/freebsd/tmp; a=$(stat -c %s $D/f.$1 2>/dev/null); sleep 3; b=$(stat -c %s $D/f.$1 2>/dev/null)
echo "FST $1 $(date +%T): bytes $a -> $b rc=$(cat $D/f.$1.rc 2>/dev/null) log: $(tr '\r\n' '||' < $D/f.$1.log 2>/dev/null | tail -c 200)"
echo "FST-$1-DONE"
