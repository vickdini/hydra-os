#!/bin/bash
# w26-k "docker" phase (tests/containers/vm-docker.sh docker): containerd + dockerd as the
# Docker integration starts them on Hydra (both in one private mount namespace; the
# "native" snapshotter, cgroupfs), then hello-world and busybox over the default bridge
# network (bridge docker0, veth, iptables-nft MASQUERADE). Timed.
URL=$1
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
t0=$(ms)
timeout -k 10 300 docker pull hello-world 2>&1 | tail -1
echo "RESULT pull hello-world took $(secs $t0) s"
t0=$(ms)
timeout -k 10 180 docker run --rm hello-world > /tmp/hw.out 2>&1
rc=$?
echo "RESULT run hello-world rc=$rc took $(secs $t0) s: $(grep -m1 'Hello from Docker' /tmp/hw.out || head -3 /tmp/hw.out | tr '\n' ';' | cut -c1-600)"
if [ $rc -ne 0 ]; then
    t0=$(ms)
    timeout -k 10 180 docker run --rm --security-opt seccomp=unconfined hello-world > /tmp/hw.out 2>&1
    echo "RESULT run hello-world seccomp=unconfined rc=$? took $(secs $t0) s: $(grep -m1 'Hello from Docker' /tmp/hw.out || head -3 /tmp/hw.out | tr '\n' ';' | cut -c1-600)"
fi
t0=$(ms)
timeout -k 10 300 docker pull busybox 2>&1 | tail -1
echo "RESULT pull busybox took $(secs $t0) s"
t0=$(ms)
timeout -k 10 120 docker run --rm busybox wget -qO- "http://10.0.2.2:$HOSTPORT/docker.sh" > /tmp/bb.out 2>&1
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
