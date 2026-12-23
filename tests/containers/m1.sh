#!/bin/bash
# w26-k milestone 1 probe: containerd + dockerd in one private mount namespace (the initial
# one's layout is fixed), no firewall, no bridge; hello-world with the host network.
URL=$1
say() { echo "$*"; }
L=/var/log/w26k; mkdir -p $L /etc/w26k
run_try() { # name daemon.json-content
    local name=$1
    echo "$2" > /etc/w26k/$name.json
    pkill -x dockerd; pkill -x containerd; sleep 2; pkill -9 -x dockerd; pkill -9 -x containerd
    rm -f /run/containerd/containerd.sock /var/run/docker.pid /run/docker.sock
    say "=== $name: $2"
    unshare -m --propagation private bash -c "
        containerd >$L/ctd-$name.log 2>&1 &
        for i in \$(seq 1 60); do [ -S /run/containerd/containerd.sock ] && break; sleep 0.5; done
        exec dockerd --debug --config-file /etc/w26k/$name.json --iptables=false --ip6tables=false --bridge=none >$L/dkd-$name.log 2>&1" &
    local t0=$(date +%s.%N)
    for _ in $(seq 1 60); do timeout 5 docker version >/dev/null 2>&1 && break; sleep 1; done
    say "dockerd up after $(echo "$(date +%s.%N) - $t0" | bc) s: $(timeout 5 docker version --format '{{.Server.Version}}' 2>&1 | head -1)"
    say "info: $(timeout 20 docker info 2>&1 | grep -E 'Storage Driver|Cgroup Driver|Cgroup Version|driver-type' | tr '\n' ';')"
    t0=$(date +%s.%N)
    timeout 300 docker pull hello-world 2>&1 | tail -2
    say "pull took $(echo "$(date +%s.%N) - $t0" | bc) s"
    for opt in "" "--security-opt seccomp=unconfined"; do
        t0=$(date +%s.%N)
        timeout 120 docker run --rm --network host $opt hello-world > /tmp/hw.out 2>&1
        say "run ($opt) rc=$? took $(echo "$(date +%s.%N) - $t0" | bc) s:"
        head -4 /tmp/hw.out | cut -c1-600
    done
    say "dockerd errors:"
    grep -aiE 'level=(error|fatal|warn)' $L/dkd-$name.log | tail -n 25 | cut -c1-500
    say "containerd errors:"
    grep -aiE 'level=(error|fatal|warn)' $L/ctd-$name.log | tail -n 25 | cut -c1-500
}
run_try native '{"exec-opts":["native.cgroupdriver=cgroupfs"],"storage-driver":"native"}'
run_try vfs '{"exec-opts":["native.cgroupdriver=cgroupfs"],"features":{"containerd-snapshotter":false},"storage-driver":"vfs"}'
# runc by hand (busybox-less: hello-world's rootfs from the vfs store)
say "runc: $(runc --version | head -1)"
pkill -x dockerd; sleep 2; pkill -x containerd; sleep 1
