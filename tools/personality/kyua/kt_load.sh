#!/bin/bash
# kt_load.sh URL: kill-test load (as root in the Ubuntu root): FreeBSD sh loop, top -b, tail -f
# on a growing file, kqloop, and a FreeBSD sh loop with stty inside a pty (Linux script(1)).
U=$1
F="chroot /freebsd /usr/bin/env -i PATH=/sbin:/bin:/usr/sbin:/usr/bin HOME=/root TERM=xterm"
rm -f /freebsd/tmp/k.*
curl -fsS -o /freebsd/tmp/kqloop $U/kqloop && chmod 755 /freebsd/tmp/kqloop
(setsid $F /bin/sh -c 'i=0; while :; do i=$((i+1)); ls -l /etc > /tmp/k.ls 2>&1 || echo "ls failed at $i: $(head -1 /tmp/k.ls)"; n=$(echo abc | wc -c) || echo "pipe failed at $i"; echo $i > /tmp/k.fsh; sleep 0.3; done' > /freebsd/tmp/k.fshlog 2>&1 &)
(setsid $F /usr/bin/top -b -s 1 -d 100000 > /freebsd/tmp/k.top 2>&1 &)
(setsid $F /bin/sh -c 'i=0; while :; do i=$((i+1)); echo "line $i" >> /tmp/k.grow || echo "append failed at $i"; sleep 0.2; done' > /freebsd/tmp/k.growlog 2>&1 &)
sleep 1
(setsid $F /usr/bin/tail -f /tmp/k.grow > /freebsd/tmp/k.tail 2> /freebsd/tmp/k.tailerr &)
(setsid $F /tmp/kqloop /tmp/k.kq > /dev/null 2> /freebsd/tmp/k.kqerr &)
if command -v script > /dev/null; then
  (setsid script -qfc "$F /bin/sh -c 'i=0; while :; do i=\$((i+1)); stty size > /tmp/k.stty 2>&1 || echo stty failed at \$i; echo \$i > /tmp/k.pty; sleep 0.5; done'" /freebsd/tmp/k.ptylog < /dev/null > /dev/null 2>&1 &)
else
  echo "no script(1): pty part skipped"
fi
sleep 3
echo "STARTED fsh=$(cat /freebsd/tmp/k.fsh) top=$(grep -c 'load averages' /freebsd/tmp/k.top) grow=$(wc -l < /freebsd/tmp/k.grow) tail=$(wc -l < /freebsd/tmp/k.tail) kq=$(cat /freebsd/tmp/k.kq) pty=$(cat /freebsd/tmp/k.pty 2>/dev/null)"
