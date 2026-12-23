#!/bin/bash
# w26-k "docker" phase (tests/containers/vm-docker.sh docker): containerd + dockerd as the
# Docker integration starts them on Hydra (both in one private mount namespace; the
# "native" snapshotter, cgroupfs), then hello-world and busybox over the default bridge
# network (bridge docker0, veth, iptables-nft MASQUERADE). Timed.
URL=$1
# (review 1: only in a test VM, started by vm-guest.sh)
[ "${W26K_GUEST:-}" = 1 ] || { echo "$0: only in a test VM (vm-guest.sh)"; exit 1; }
HOSTPORT=${URL##*:}
L=/var/log/w26k
mkdir -p $L /etc/docker
ms() { local t=${EPOCHREALTIME/./}; echo $((t / 1000)); }
secs() { echo "$(( ($(ms) - $1) / 1000 )).$(( ($(ms) - $1) % 1000 / 100 ))"; }
rm -f /run/containerd/containerd.sock /var/run/docker.pid /run/docker.sock
# the Docker integration (install-services.sh docker: hydra-docker-start, the units' drop-ins,
# daemon.json); the package is in the base overlay already
curl -sf "$URL/install-services.sh" -o /tmp/install-services.sh && bash /tmp/install-services.sh docker 2>&1 | tail -3
echo "daemon.json: $(tr -d '\n ' < /etc/docker/daemon.json)"
t0=$(ms)
if [ -x /usr/local/sbin/hydra-docker-start ]; then
    /usr/local/sbin/hydra-docker-start >$L/start.log 2>&1 &
else
    unshare -m --propagation private bash -c "
        containerd >$L/ctd.log 2>&1 &
        for i in \$(seq 1 60); do [ -S /run/containerd/containerd.sock ] && break; sleep 0.5; done
        exec dockerd --debug >$L/dkd.log 2>&1" &
fi
for _ in $(seq 1 90); do timeout -k 10 5 docker version >/dev/null 2>&1 && break; sleep 1; done
echo "dockerd up after $(secs $t0) s: $(timeout -k 10 5 docker version --format '{{.Server.Version}}' 2>&1 | head -1)"
echo "info: $(timeout -k 10 20 docker info 2>&1 | grep -E 'Storage Driver|Cgroup Driver|Cgroup Version|WARNING' | tr '\n' ';' | cut -c1-600)"
echo "docker0: $(ip -o addr show docker0 2>&1 | head -1 | cut -c1-120)"
echo "ip_forward: $(cat /proc/sys/net/ipv4/ip_forward)"
echo "nat rules: $(iptables -t nat -S 2>&1 | tr '\n' ';' | cut -c1-500)"
echo "routes before: $(ip route 2>&1 | tr '\n' ';' | cut -c1-300)"
t0=$(ms)
# (up to three tries: a failed name lookup of the registry is reported, not fatal)
for try in 1 2 3; do timeout -k 10 90 docker pull hello-world > /tmp/pull.out 2>&1 && break; tail -1 /tmp/pull.out | cut -c1-300; sleep 2; done
tail -1 /tmp/pull.out | cut -c1-200
echo "RESULT pull hello-world took $(secs $t0) s (try $try)"
t0=$(ms)
timeout -k 10 180 docker run --rm hello-world > /tmp/hw.out 2>&1 &
hw=$!
# (a run still going after 15 s: what is left of it)
for _ in $(seq 1 15); do kill -0 $hw 2>/dev/null || break; sleep 1; done
if kill -0 $hw 2>/dev/null; then echo "after 15 s: $(ps -eo pid,ppid,stat,comm | grep -E 'containerd-shim|runc|hello|docker' | tr -s ' \n' ' ' | cut -c1-400)"; fi
wait $hw
rc=$?
echo "RESULT run hello-world rc=$rc took $(secs $t0) s: $(grep -m1 'Hello from Docker' /tmp/hw.out || head -3 /tmp/hw.out | tr '\n' ';' | cut -c1-600)"
# (twice more: the run time without the first run's setup)
for n in 2 3 4 5; do
    t0=$(ms); timeout -k 10 120 docker run --rm hello-world > /tmp/hw$n.out 2>&1 &
    hw=$!
    for _ in $(seq 1 15); do kill -0 $hw 2>/dev/null || break; sleep 1; done
    if kill -0 $hw 2>/dev/null; then
        echo "  #$n after 15 s: $(ps -eo pid,ppid,stat,args | grep -E 'containerd-shim|runc|hello' | grep -v grep | tr -s ' \n' ' ' | cut -c1-600)"
        # (runc's own log of the stuck create)
        for f in /run/containerd/io.containerd.runtime.v2.task/moby/*/log.json; do echo "  log $f: $(tail -c 600 $f | tr '\n' ';')"; done
        # (review 1, hypothesis H1: what the container's group still holds, from outside)
        for g in /sys/fs/cgroup/docker/*/; do [ -d "$g" ] && echo "  cgroup $g procs=[$(tr '\n' ' ' < $g/cgroup.procs 2>&1)] events=[$(tr '\n' ' ' < $g/cgroup.events 2>&1)]"; done
        # (a CLI still running with no container made: its threads' states and calls)
        for p in $(pgrep -x docker); do echo "  docker $p threads: $(for t in /proc/$p/task/*; do echo "$(cut -d' ' -f3 $t/stat 2>/dev/null):$(cut -d' ' -f1 $t/syscall 2>/dev/null)"; done | sort | uniq -c | tr -s ' \n' ' ')"; done
        for p in $(pgrep -x runc) $(pgrep -f '^/hello$'); do echo "  pid $p: $(grep -E '^(State|Tgid|PPid|NSpid|SigPnd|ShdPnd|SigBlk)' /proc/$p/status 2>&1 | tr '\n\t' '  ')"; done
    fi
    wait $hw
    echo "RESULT run hello-world #$n rc=$? took $(secs $t0) s: $(grep -c 'Hello from Docker' /tmp/hw$n.out)"
done
echo "routes after hello-world: $(ip route 2>&1 | tr '\n' ';' | cut -c1-300)"
echo "links after hello-world: $(ip -o link 2>&1 | cut -d' ' -f2 | tr '\n' ' ')"
if [ $rc -ne 0 ]; then
    t0=$(ms)
    timeout -k 10 180 docker run --rm --security-opt seccomp=unconfined hello-world > /tmp/hw.out 2>&1
    echo "RESULT run hello-world seccomp=unconfined rc=$? took $(secs $t0) s: $(grep -m1 'Hello from Docker' /tmp/hw.out || head -3 /tmp/hw.out | tr '\n' ';' | cut -c1-600)"
fi
t0=$(ms)
# (up to three tries: a failed name lookup of the registry is reported, not fatal)
for try in 1 2 3; do timeout -k 10 90 docker pull busybox > /tmp/pull.out 2>&1 && break; tail -1 /tmp/pull.out | cut -c1-300; sleep 2; done
tail -1 /tmp/pull.out | cut -c1-200
echo "RESULT pull busybox took $(secs $t0) s (try $try)"
if [ $rc -ne 0 ]; then
    # runc by hand on busybox's root, with its debug log (runc init's errors stay in it)
    B=/var/tmp/w26k-bundle; rm -rf $B; mkdir -p $B/rootfs
    # (the image's layers from docker save; docker export is not used: see the doc)
    mkdir -p $B/img; timeout -k 10 120 docker save busybox | tar -x -C $B/img 2>&1 | tail -2
    for b in $B/img/blobs/sha256/*; do tar -xf "$b" -C $B/rootfs 2>/dev/null; done
    echo "bundle: $(ls $B/rootfs | tr '\n' ' ')"
    (cd $B && runc spec && sed -i 's/"terminal": true/"terminal": false/; s/"sh"$/"echo", "W26K-RUNC-HELLO"/' config.json)
    (cd $B && timeout -s KILL 60 unshare -m --propagation private runc --debug --log /tmp/runc.log run w26k1 > /tmp/runc.out 2>&1 < /dev/null)
    echo "runc rc=$?: $(head -c 400 /tmp/runc.out | tr '\n' ';')"
    grep -a 'procError\|level=error\|level=warn' /tmp/runc.log | tail -n 6 | cut -c1-500
    runc delete -f w26k1 >/dev/null 2>&1
    if ! grep -q W26K-RUNC-HELLO /tmp/runc.out; then
        (cd $B && timeout -s KILL 60 unshare -m --propagation private strace -f -v -s 200 -o /tmp/st.txt runc run w26k2 > /dev/null 2>&1 < /dev/null)
        pkill -9 -x runc; runc delete -f w26k2 >/dev/null 2>&1
        echo "strace: the last calls before the error:"
        n=$(grep -n 'procError' /tmp/st.txt | head -1 | cut -d: -f1)
        [ -n "$n" ] || n=$(wc -l < /tmp/st.txt)
        head -n $n /tmp/st.txt | grep -vE 'futex|rt_sig|mmap|munmap|sched_|nanosleep|madvise|gettid|getpid|clock_|epoll|sigaltstack|mprotect|prctl|getrlimit|fcntl|resumed>\) += 0$' | tail -n 45 | cut -c1-330
    fi
fi
t0=$(ms)
timeout -k 10 120 docker run --rm busybox wget -T 30 -qO- "http://10.0.2.2:$HOSTPORT/docker.sh" > /tmp/bb.out 2>&1
echo "RESULT busybox wget 10.0.2.2 rc=$? took $(secs $t0) s: $(grep -c W26K /tmp/bb.out 2>/dev/null) lines; $(head -2 /tmp/bb.out | tr '\n' ';' | cut -c1-300)"
t0=$(ms)
timeout -k 10 120 docker run --rm busybox wget -qO- http://example.com > /tmp/bb2.out 2>&1
echo "RESULT busybox wget example.com rc=$? took $(secs $t0) s: $(grep -o '<title>[^<]*' /tmp/bb2.out || head -2 /tmp/bb2.out | tr '\n' ';' | cut -c1-300)"
timeout -k 10 60 docker run --rm busybox ip -o addr 2>&1 | cut -c1-120 | head -4
echo "processes: $(ps -eo comm= | sort | uniq -c | sort -rn | head -12 | tr -s ' \n' ' ')"
echo "containers left: $(timeout -k 10 20 docker ps -aq | wc -l)"
echo "dockerd errors:"
grep -aiE 'level=(error|fatal|warn)' $L/dkd.log $L/start.log 2>/dev/null | tail -n 25 | cut -c1-500
echo "containerd errors:"
grep -aiE 'level=(error|fatal)' $L/ctd.log /var/log/hydra-docker/containerd.log 2>/dev/null | tail -n 15 | cut -c1-500
pkill -x dockerd; sleep 3; pkill -x containerd; sleep 1
echo "after stop: veth left $(ip -o link | grep -c veth), docker0 $(ip -o link show docker0 >/dev/null 2>&1 && echo kept || echo gone)"
