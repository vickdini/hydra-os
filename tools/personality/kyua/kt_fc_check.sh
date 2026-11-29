#!/bin/bash
# kt_fc_check.sh LABEL: the FC kill-test load's state: counters before/after 4 s, errors.
s() { echo "$(cat /freebsd/tmp/k.fpty 2>/dev/null)|$(cat /tmp/k.lpty 2>/dev/null)|$(grep -c 'load averages' /freebsd/tmp/k.top 2>/dev/null)"; }
a=$(s); sleep 4; b=$(s)
echo "KT $1: fpty|lpty|top $a -> $b"
echo "KT $1: ftty=$(cat /freebsd/tmp/k.ftty 2>/dev/null) fstty=$(cat /freebsd/tmp/k.fstty 2>/dev/null) | ltty=$(cat /tmp/k.ltty 2>/dev/null) lstty=$(cat /tmp/k.lstty 2>/dev/null)"
grep -a 'failed' /freebsd/tmp/k.fptylog 2>/dev/null | tail -2 | sed "s/^/KT $1: fpty: /"
grep -a 'failed' /tmp/k.lptylog 2>/dev/null | tail -2 | sed "s/^/KT $1: lpty: /"
echo "KT $1: top last: $(grep -v '^$' /freebsd/tmp/k.top | tail -1 | cut -c1-150)"
echo "KT-$1-DONE"
