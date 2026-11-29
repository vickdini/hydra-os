#!/bin/bash
# kt_fc_load.sh URL: wave13 FC kill-test load (as root in the Ubuntu root): a FreeBSD sh loop
# inside a FreeBSD pty (FreeBSD script(1): openpty), a Linux bash loop inside a Linux pty
# (Linux script(1)), both running stty and tty each round, and FreeBSD top -b.
U=$1
F="chroot /freebsd /usr/bin/env -i PATH=/sbin:/bin:/usr/sbin:/usr/bin HOME=/root TERM=xterm"
rm -f /freebsd/tmp/k.* /tmp/k.*
(setsid $F /usr/bin/script -q /tmp/k.fptylog /bin/sh -c 'i=0; while :; do i=$((i+1)); stty size > /tmp/k.fstty 2>&1 || echo "fstty failed at $i: $(cat /tmp/k.fstty)"; tty > /tmp/k.ftty 2>&1; echo $i > /tmp/k.fpty; sleep 0.5; done' < /dev/null > /dev/null 2>&1 &)
(setsid script -qfc "bash -c 'i=0; while :; do i=\$((i+1)); stty size > /tmp/k.lstty 2>&1 || echo lstty failed at \$i: \$(cat /tmp/k.lstty); tty > /tmp/k.ltty 2>&1; echo \$i > /tmp/k.lpty; sleep 0.5; done'" /tmp/k.lptylog < /dev/null > /dev/null 2>&1 &)
(setsid $F /usr/bin/top -b -s 1 -d 100000 > /freebsd/tmp/k.top 2>&1 &)
sleep 4
echo "STARTED fpty=$(cat /freebsd/tmp/k.fpty 2>/dev/null) ftty=$(cat /freebsd/tmp/k.ftty 2>/dev/null) lpty=$(cat /tmp/k.lpty 2>/dev/null) ltty=$(cat /tmp/k.ltty 2>/dev/null) top=$(grep -c 'load averages' /freebsd/tmp/k.top)"
