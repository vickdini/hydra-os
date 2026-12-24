#!/bin/bash
# w27-c "runcovl" phase: runc run of a minimal bundle whose rootfs is an overlay (lower: the
# bundle's files, upper/work: empty), as Docker's overlay2 gives runc; W27C_RUNS times
# (default 5). Prints runc's errors.
[ "${W26K_GUEST:-}" = 1 ] || { echo "$0: only in a test VM (vm-guest.sh)"; exit 1; }
N=${W27C_RUNS:-5}
B=/var/tmp/w27c-runco; rm -rf $B; mkdir -p $B/low/{proc,dev,sys,etc,tmp,bin} $B/up $B/work $B/rootfs
for f in /usr/bin/echo /usr/bin/cat /usr/bin/ls $(ldd /usr/bin/ls /usr/bin/cat | grep -o '/[^ :]*' | sort -u); do [ -f $f ] || continue; mkdir -p $B/low$(dirname $f); cp $f $B/low$f; done
cd $B && runc spec && sed -i 's/"terminal": true/"terminal": false/; s/"sh"$/"\/usr\/bin\/echo", "W27C-RUNC-HELLO"/' config.json
# (W27C_RUNCOVL_INFO=1: without the devpts mount, the container prints its mountinfo and /dev)
if [ "${W27C_RUNCOVL_INFO:-}" = 1 ]; then
python3 - <<'PY'
import json
c = json.load(open("config.json"))
c["mounts"] = [m for m in c["mounts"] if m["destination"] in ("/proc", "/dev")]
c["process"]["args"] = ["/usr/bin/cat", "/proc/self/mountinfo"]
json.dump(c, open("config.json", "w"))
PY
fi
export B N
unshare -m --propagation private bash -c '
mount -t overlay overlay -o lowerdir=$B/low,upperdir=$B/up,workdir=$B/work $B/rootfs || exit 1
ok=0
for i in $(seq 1 $N); do
    timeout -k 5 20 runc --debug --log /tmp/ro$i.log run w27co$i > /tmp/ro$i.out 2>&1 < /dev/null
    [ "${W27C_RUNCOVL_INFO:-}" = 1 ] && sed "s/^/MI /" /tmp/ro$i.out | head -30
    if grep -q W27C-RUNC-HELLO /tmp/ro$i.out; then ok=$((ok+1)); else
        echo "run $i: $(tail -n 2 /tmp/ro$i.out | cut -c1-300 | tr "\n" ";")"
        grep -iE "error|mount" /tmp/ro$i.log | tail -n 12 | cut -c1-300
    fi
    timeout -s KILL 10 runc delete -f w27co$i >/dev/null 2>&1
done
echo "upper after: $(cd $B/up && find . | head -20 | tr "\n" " ")"
echo "RESULT runc on overlay ok $ok/$N"
'
