#!/bin/bash
# kt_check.sh LABEL: the kill-test load's state: counters before/after 4 s, error logs.
D=/freebsd/tmp
s() { echo "$(cat $D/k.fsh 2>/dev/null)|$(grep -c 'load averages' $D/k.top 2>/dev/null)|$(wc -l < $D/k.grow 2>/dev/null)|$(wc -l < $D/k.tail 2>/dev/null)|$(cut -d' ' -f1 $D/k.kq 2>/dev/null)|$(cat $D/k.pty 2>/dev/null)"; }
a=$(s); sleep 4; b=$(s)
echo "KT $1: fsh|top|grow|tail|kq|pty $a -> $b"
for f in fshlog growlog tailerr kqerr; do n=$(wc -l < $D/k.$f 2>/dev/null); [ "${n:-0}" != 0 ] && echo "KT $1: k.$f $n lines; last: $(tail -2 $D/k.$f | tr '\n' '|' | cut -c1-200)"; done
grep -v '^[0-9]* [0-9]*$' $D/k.stty 2>/dev/null | head -2 | sed "s/^/KT $1: stty: /"
grep -a 'failed' $D/k.ptylog 2>/dev/null | tail -2 | sed "s/^/KT $1: pty: /"
echo "KT $1: top last: $(grep -v '^$' $D/k.top | tail -2 | tr '\n' '|' | cut -c1-200)"
echo "KT-$1-DONE"
