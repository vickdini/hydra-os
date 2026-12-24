#!/bin/bash
# w27-c "runcseq" phase: tests/containers/runcseq.py on an overlay rootfs.
URL=$1
[ "${W26K_GUEST:-}" = 1 ] || { echo "$0: only in a test VM (vm-guest.sh)"; exit 1; }
B=/var/tmp/w27c-seq; rm -rf $B; mkdir -p $B/low/dev $B/low/proc $B/up $B/work $B/rootfs
curl -sf "$URL/runcseq.py" -o /tmp/runcseq.py
unshare -m --propagation private bash -c "mount -t overlay overlay -o lowerdir=$B/low,upperdir=$B/up,workdir=$B/work $B/rootfs && W27C_FSMOUNT=${W27C_FSMOUNT:-} unshare -m -p -f -i -u -n python3 /tmp/runcseq.py $B/rootfs $B/up" 2>&1
