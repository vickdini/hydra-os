#!/bin/bash
# w27-c "dockerloop" phase (tests/containers/vm-docker.sh dockerloop): containerd + dockerd as
# the Docker integration starts them (hydra-docker-start), then `docker run --rm hello-world`
# W27C_DRUNS times (default 20) with Docker's default seccomp profile, then busybox through
# the bridge. A run still going after 20 s is a stall: its processes are printed and the line
# "W27C-NMI" asks vm-docker.sh for a kernel task dump.
URL=$1
[ "${W26K_GUEST:-}" = 1 ] || { echo "$0: only in a test VM (vm-guest.sh)"; exit 1; }
N=${W27C_DRUNS:-20}
L=/var/log/w26k
mkdir -p $L /etc/docker
ms() { local t=${EPOCHREALTIME/./}; echo $((t / 1000)); }
secs() { echo "$(( ($(ms) - $1) / 1000 )).$(( ($(ms) - $1) % 1000 / 100 ))"; }
rm -f /run/containerd/containerd.sock /var/run/docker.pid /run/docker.sock
curl -sf "$URL/install-services.sh" -o /tmp/install-services.sh && bash /tmp/install-services.sh docker 2>&1 | tail -1
[ -n "${W27C_DAEMON_JSON:-}" ] && echo "$W27C_DAEMON_JSON" > /etc/docker/daemon.json
echo "daemon.json: $(tr -d '\n ' < /etc/docker/daemon.json)"
t0=$(ms)
/usr/local/sbin/hydra-docker-start >$L/start.log 2>&1 &
for _ in $(seq 1 90); do timeout -k 10 5 docker version >/dev/null 2>&1 && break; sleep 1; done
echo "dockerd up after $(secs $t0) s: $(timeout -k 10 5 docker version --format '{{.Server.Version}}' 2>&1 | head -1)"
echo "info: $(timeout -k 10 20 docker info 2>&1 | grep -E 'Storage Driver|Cgroup Driver|Cgroup Version|seccomp|WARNING' | tr '\n' ';' | cut -c1-700)"
for img in hello-world busybox; do
    t0=$(ms)
    for try in 1 2 3; do timeout -k 10 90 docker pull $img > /tmp/pull.out 2>&1 && break; tail -1 /tmp/pull.out | cut -c1-300; sleep 2; done
    echo "RESULT pull $img took $(secs $t0) s (try $try): $(tail -1 /tmp/pull.out | cut -c1-120)"
done
ok=0; stuck=0; tsum=0; tmax=0
for i in $(seq 1 $N); do
    t0=$(ms)
    timeout -k 10 120 docker run --rm hello-world > /tmp/hw$i.out 2>&1 &
    hw=$!
    for _ in $(seq 1 200); do kill -0 $hw 2>/dev/null || break; sleep 0.1; done
    if kill -0 $hw 2>/dev/null; then
        echo "STALL docker run $i: $(ps -eo pid,ppid,stat,args | grep -E 'containerd-shim|runc|hello' | grep -v grep | tr -s ' \n' ' ' | cut -c1-600)"
        for f in /run/containerd/io.containerd.runtime.v2.task/moby/*/log.json; do [ -e "$f" ] && echo "  log $f: $(tail -c 400 $f | tr '\n' ';')"; done
        echo "W27C-NMI 1"; sleep 4
        echo "W27C-NMI 2"; sleep 4
    fi
    wait $hw; rc=$?
    t=$(( $(ms) - t0 ))
    if grep -q 'Hello from Docker' /tmp/hw$i.out; then ok=$((ok+1)); tsum=$((tsum + t)); [ $t -gt $tmax ] && tmax=$t
    else stuck=$((stuck+1)); echo "run $i rc=$rc $t ms: $(head -3 /tmp/hw$i.out | tr '\n' ';' | cut -c1-400)"; fi
done
echo "RESULT docker run hello-world ok $ok/$N failed $stuck mean $(( ok ? tsum / ok : 0 )) ms max $tmax ms"
t0=$(ms)
timeout -k 10 120 docker run --rm busybox wget -T 30 -qO- "http://10.0.2.2:${URL##*:}/docker.sh" > /tmp/bb.out 2>&1
echo "RESULT busybox wget 10.0.2.2 rc=$? took $(secs $t0) s: $(grep -c W26K /tmp/bb.out 2>/dev/null) lines"
# the phases of later steps that need a running daemon (cgroup limits, seccomp profile)
for extra in ${W27C_DOCKER_EXTRA:-}; do
    if curl -sf "$URL/$extra.sh" -o /tmp/$extra.sh; then bash /tmp/$extra.sh "$URL" 2>&1; fi
done
echo "containers left: $(timeout -k 10 20 docker ps -aq | wc -l)"
echo "dockerd errors:"
grep -aiE 'level=(error|fatal)' $L/start.log /var/log/hydra-docker/*.log 2>/dev/null | tail -n 15 | cut -c1-400
pkill -x dockerd; sleep 3; pkill -x containerd; sleep 1
