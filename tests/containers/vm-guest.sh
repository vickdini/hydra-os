#!/bin/bash
# The guest half of tests/containers/vm-docker.sh (w26-k): run as root in Hydra's Ubuntu root
# from the Hydra console, one phase a boot; every result line starts with W26K.
#   vm-guest.sh PHASE URL
PHASE=$1 URL=$2
# (review 1: only in a test VM: Hydra under QEMU's user network, as vm-docker.sh boots it;
# the phases flush the firewall and kill daemons)
case "$URL" in http://10.0.2.2:*) ;; *) echo "vm-guest.sh: not a test VM's URL: $URL"; exit 1 ;; esac
grep -q "Hydra Microkernel" /proc/version 2>/dev/null || { echo "vm-guest.sh: not Hydra"; exit 1; }
export W26K_GUEST=1
say() { echo "W26K $*"; }
sayf() { sed -u "s/^/W26K   /"; }
cd /tmp || exit 1
fetch() { curl -sf "$URL/$1" -o "/tmp/$1" && chmod +x "/tmp/$1"; }
# (w27-c: the caller's W27C_* settings)
curl -sf "$URL/w27c.env" -o /tmp/w27c.env && . /tmp/w27c.env

# containerd and dockerd by hand (the Hydra shell runs no system manager)
start_docker() {
    mkdir -p /var/log/w26k
    if ! pgrep -x containerd >/dev/null; then
        (setsid containerd >/var/log/w26k/containerd.log 2>&1 &)
    fi
    for _ in $(seq 1 60); do [ -S /run/containerd/containerd.sock ] && break; sleep 0.5; done
    say "containerd socket: $([ -S /run/containerd/containerd.sock ] && echo up || echo missing)"
    local t0=$(date +%s.%N)
    (setsid dockerd ${DOCKERD_ARGS:-} >/var/log/w26k/dockerd.log 2>&1 &)
    for _ in $(seq 1 60); do timeout 5 docker version >/dev/null 2>&1 && break; sleep 1; done
    say "dockerd up after $(echo "$(date +%s.%N) - $t0" | bc) s: $(timeout 5 docker version --format '{{.Server.Version}}' 2>&1 | head -1)"
    say "dockerd log tail:"
    tail -n 15 /var/log/w26k/dockerd.log | cut -c1-300 | sayf
}
stop_docker() {
    pkill -x dockerd
    sleep 3
    pkill -9 -x dockerd
    pkill -x containerd
    sleep 1
}
logs() {
    say "dockerd log (last ${1:-30}, errors):"
    grep -aiE 'level=(error|fatal|warn)' /var/log/w26k/dockerd.log | tail -n ${1:-30} | cut -c1-400 | sayf
    say "containerd log (errors):"
    grep -aiE 'level=(error|fatal)' /var/log/w26k/containerd.log | tail -n 12 | cut -c1-400 | sayf
}

say "phase $PHASE ($(uname -r))"
case $PHASE in
base)
    fetch install-services.sh
    t0=$(date +%s)
    bash /tmp/install-services.sh docker 2>&1 | tail -5 | sayf
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends nftables strace iptables iproute2 bc >/tmp/apt2.log 2>&1
    say "extra tools: rc=$? $(tail -1 /tmp/apt2.log)"
    say "install took $(($(date +%s) - t0)) s"
    say "versions: $(dpkg-query -W -f='${Package}=${Version} ' docker.io containerd runc iptables nftables 2>&1)"
    say "iptables: $(readlink -f /usr/sbin/iptables)"
    ;;
probe)
    say "cgroup: $(stat -fc %T /sys/fs/cgroup 2>&1) controllers=$(cat /sys/fs/cgroup/cgroup.controllers 2>&1) subtree=$(cat /sys/fs/cgroup/cgroup.subtree_control 2>&1)"
    say "statfs /var/lib: $(stat -fc '%T %t' /var/lib 2>&1)"
    say "resolv.conf: $(grep -v '^#' /etc/resolv.conf | tr '\n' ';')"
    say "ip_forward: $(cat /proc/sys/net/ipv4/ip_forward 2>&1)"
    say "iptables -L: $(iptables -L 2>&1 | head -3 | tr '\n' ';')"
    say "nft list ruleset: $(nft list ruleset 2>&1 | head -3 | tr '\n' ';')"
    say "mount overlay: $(mkdir -p /tmp/ov/{l,u,w,m}; mount -t overlay overlay -o lowerdir=/tmp/ov/l,upperdir=/tmp/ov/u,workdir=/tmp/ov/w /tmp/ov/m 2>&1; echo rc=$?)"
    say "ip link add type bridge: $(ip link add w26br type bridge 2>&1; echo rc=$?)"
    say "ip netns add: $(ip netns add w26 2>&1; echo rc=$?; ip netns list 2>&1)"
    say "unshare -n ip link: $(unshare -n ip -o link 2>&1 | tr '\n' ';')"
    DOCKERD_ARGS="--debug"
    start_docker
    say "docker info: $(timeout 30 docker info 2>&1 | grep -E 'Storage Driver|Cgroup|Driver|ERROR|WARN|error|Backing' | head -12 | tr '\n' ';')"
    logs 40
    if timeout 5 docker version >/dev/null 2>&1; then
        t0=$(date +%s.%N)
        timeout 300 docker pull hello-world 2>&1 | tail -3 | sayf
        say "pull took $(echo "$(date +%s.%N) - $t0" | bc) s"
        t0=$(date +%s.%N)
        timeout 180 docker run --rm hello-world 2>&1 | head -4 | sayf
        say "run took $(echo "$(date +%s.%N) - $t0" | bc) s"
        logs 30
    fi
    stop_docker
    # second try without the firewall and the bridge (what breaks first in runc)
    say "--- dockerd --iptables=false --ip6tables=false --bridge=none"
    DOCKERD_ARGS="--debug --iptables=false --ip6tables=false --bridge=none"
    start_docker
    if timeout 5 docker version >/dev/null 2>&1; then
        timeout 300 docker pull hello-world 2>&1 | tail -2 | sayf
        t0=$(date +%s.%N)
        timeout 180 docker run --rm --network none hello-world 2>&1 | head -4 | sayf
        say "run took $(echo "$(date +%s.%N) - $t0" | bc) s"
        timeout 180 docker run --rm --network none --security-opt seccomp=unconfined hello-world 2>&1 | head -4 | sayf
    fi
    logs 40
    say "dockerd log tail:"
    tail -n 25 /var/log/w26k/dockerd.log | cut -c1-400 | sayf
    stop_docker
    ;;
*)
    if fetch "$PHASE.sh"; then
        bash "/tmp/$PHASE.sh" "$URL" 2>&1 | sayf
    else
        say "unknown phase $PHASE"
    fi
    ;;
esac
say "phase $PHASE done"
