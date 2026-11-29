#!/bin/bash
# kt_fetch.sh URL LABEL MB: starts FreeBSD fetch of URL/slow/MB in the background (as root in
# the Ubuntu root); kt_fstat.sh LABEL shows its progress and exit status.
F="chroot /freebsd /usr/bin/env -i PATH=/sbin:/bin:/usr/sbin:/usr/bin HOME=/root TERM=dumb"
rm -f /freebsd/tmp/f.$2*
(setsid $F /bin/sh -c "fetch -o /tmp/f.$2 $1/slow/$3 > /tmp/f.$2.log 2>&1; echo \$? > /tmp/f.$2.rc" &)
sleep 2; echo "FETCH $2 started: $(stat -c %s /freebsd/tmp/f.$2 2>/dev/null) bytes"
