#!/bin/bash
# w27-c "runcloop" phase (tests/containers/vm-docker.sh runcloop): runc run of a minimal
# bundle N times (W27C_RUNS, default 50), no Docker. A run still going after 8 s is a stall:
# the threads of every runc process (state, wchan, syscall) are printed, then the line
# "W27C-NMI" asks vm-docker.sh for a kernel task dump (twice, 3 s apart, so ticks and rips
# can be compared), then the run is killed.
[ "${W26K_GUEST:-}" = 1 ] || { echo "$0: only in a test VM (vm-guest.sh)"; exit 1; }
N=${W27C_RUNS:-50}
B=/var/tmp/w27c-runc; rm -rf $B; mkdir -p $B/rootfs/{proc,dev,sys,etc,tmp,bin}
for f in /usr/bin/echo $(ldd /usr/bin/echo | grep -o '/[^ ]*'); do mkdir -p $B/rootfs$(dirname $f); cp $f $B/rootfs$f; done
cd $B && runc spec && sed -i 's/"terminal": true/"terminal": false/; s/"sh"$/"\/usr\/bin\/echo", "W27C-RUNC-HELLO"/' config.json
threads() {
    for p in $(pgrep -x runc) $(pgrep -f '^runc init'); do
        echo "  pid $p $(tr '\0' ' ' < /proc/$p/cmdline 2>/dev/null | cut -c1-60): $(grep -E '^(State|NSpid|SigPnd|ShdPnd|SigBlk)' /proc/$p/status 2>&1 | tr '\n\t' '  ')"
        for t in /proc/$p/task/*; do
            echo "    tid ${t##*/} $(cut -d' ' -f3 $t/stat 2>/dev/null) wchan=$(cat $t/wchan 2>/dev/null) sys=$(cut -d' ' -f1-3 $t/syscall 2>/dev/null)"
        done
    done | sort -u | head -60
}
ok=0; stuck=0; tsum=0; tmax=0
for i in $(seq 1 $N); do
    t0=${EPOCHREALTIME/./}
    unshare -m --propagation private runc --debug --log /tmp/r$i.log run w27c$i > /tmp/r$i.out 2>&1 < /dev/null &
    rp=$!
    for _ in $(seq 1 80); do kill -0 $rp 2>/dev/null || break; sleep 0.1; done
    if kill -0 $rp 2>/dev/null; then
        echo "STALL run $i: log tail: $(tail -n 3 /tmp/r$i.log | cut -c1-200 | tr '\n' ';')"
        ps -eo pid,ppid,stat,comm | tail -n 12
        threads
        echo "W27C-NMI 1"; sleep 4
        threads
        echo "W27C-NMI 2"; sleep 4
        kill -9 $rp; pkill -9 -x runc; pkill -9 -f '^runc init'
    fi
    wait $rp; rc=$?
    t1=${EPOCHREALTIME/./}
    ms=$(( (t1 - t0) / 1000 ))
    if grep -q W27C-RUNC-HELLO /tmp/r$i.out; then ok=$((ok+1)); tsum=$((tsum + ms)); [ $ms -gt $tmax ] && tmax=$ms; else stuck=$((stuck+1)); echo "run $i rc=$rc $ms ms: $(tail -n 2 /tmp/r$i.out | cut -c1-200 | tr '\n' ';')"; fi
    timeout -s KILL 10 runc delete -f w27c$i >/dev/null 2>&1
    [ $((i % 10)) = 0 ] && echo "after $i: ok $ok stuck $stuck"
done
echo "RESULT runc ok $ok/$N stuck $stuck mean $(( ok ? tsum / ok : 0 )) ms max $tmax ms"
