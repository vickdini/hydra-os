#!/bin/bash
# w28-f: Docker right after a boot (the NUC, 2026-12-26: after a cold boot every `docker run`
# failed with `exec: "/hello": stat /hello: no such file or directory` until docker was
# restarted by hand). Run as root in Hydra's Ubuntu root once the desktop's system manager
# has started the units (tests/containers/vm-bootdocker.sh boots it so, or on the NUC:
# `sudo bash bootdocker.sh`). Prints the daemons (process, parent, mount namespace, unit) and
# runs containers; the last line is "BOOTDOCKER PASS" or "BOOTDOCKER FAIL: why".
#   bootdocker.sh [URL]     (URL: unused, for vm-guest.sh)
say() { echo "BOOTDOCKER $*"; }
fail=""
command -v docker >/dev/null || { say "docker is not installed"; echo "BOOTDOCKER FAIL: no docker"; exit 1; }
# The manager starts docker at boot: wait for it (at most 180 s)
for i in $(seq 1 180); do
    [ "$(systemctl is-active docker.service 2>/dev/null)" = active ] && timeout 5 docker version >/dev/null 2>&1 && break
    sleep 1
done
say "docker.service: $(systemctl is-active docker.service 2>&1) after ${i} s; containerd.service: $(systemctl is-active containerd.service 2>&1); docker.socket: $(systemctl is-active docker.socket 2>&1)"
say "containerd.service ExecStart: $(systemctl show -p ExecStart containerd.service 2>&1 | cut -c1-200)"
ns_of() { readlink /proc/$1/ns/mnt 2>/dev/null || echo "?"; }
dpid=$(pgrep -x dockerd | head -1)
say "dockerd: ${dpid:-none} (mount namespace $( [ -n "$dpid" ] && ns_of $dpid))"
n=0
for p in $(pgrep -x containerd); do
    n=$((n + 1))
    say "containerd $p: parent $(awk '{print $4}' /proc/$p/stat 2>/dev/null) ($(cat /proc/$(awk '{print $4}' /proc/$p/stat 2>/dev/null)/comm 2>/dev/null)), mount namespace $(ns_of $p), cgroup $(cat /proc/$p/cgroup 2>/dev/null | tr '\n' ' ')"
    if [ -n "$dpid" ] && [ "$(ns_of $p)" != "$(ns_of $dpid)" ]; then
        say "  this containerd is NOT in dockerd's mount namespace"
    fi
done
say "containerd processes: $n; sockets: $(ls -l /run/hydra-docker/containerd.sock /run/containerd/containerd.sock 2>&1 | cut -c1-90 | tr '\n' ';')"
tail -4 /var/log/hydra-docker/start.log 2>/dev/null | cut -c1-250 | sed 's/^/BOOTDOCKER   start.log: /'
[ "$n" = 1 ] || fail="$fail containerd-count=$n"
for p in $(pgrep -x containerd); do
    [ -n "$dpid" ] && [ "$(ns_of $p)" != "$(ns_of $dpid)" ] && fail="$fail containerd-outside"
done
# The images (pulled now if missing: the VM has the network)
for img in hello-world busybox; do
    docker image inspect $img >/dev/null 2>&1 || timeout 300 docker pull -q $img >/dev/null 2>&1
done
ok=0
for k in 1 2 3; do
    out=$(timeout 120 docker run --rm hello-world 2>&1)
    if echo "$out" | grep -q "Hello from Docker"; then ok=$((ok + 1)); else say "run $k: $(echo "$out" | tail -2 | tr '\n' ' ' | cut -c1-300)"; fi
done
say "docker run --rm hello-world: $ok/3"
[ $ok = 3 ] || fail="$fail hello-world=$ok/3"
out=$(timeout 120 docker run --rm busybox echo busybox-ok 2>&1)
say "docker run --rm busybox echo: $(echo "$out" | tail -1 | cut -c1-200)"
echo "$out" | grep -q busybox-ok || fail="$fail busybox"
grep -aE 'failed to remove mount temp dir|level=error' /var/log/hydra-docker/*.log 2>/dev/null | tail -3 | cut -c1-300 | sed 's/^/BOOTDOCKER   /'
journalctl -u docker.service --no-pager 2>/dev/null | grep -a 'failed to remove mount temp dir' | tail -2 | cut -c1-300 | sed 's/^/BOOTDOCKER   journal: /'
if [ -n "$fail" ]; then
    # (review 1: what shows why, before anything is restarted)
    d() { sed 's/^/BOOTDOCKER   /' | cut -c1-300; }
    echo "units:" | d
    for f in /etc/systemd/system/docker.service.d/*.conf /etc/systemd/system/containerd.service.d/*.conf; do
        [ -f "$f" ] && { echo "$f:"; grep -v '^#' "$f"; } | d
    done
    ls -l /etc/systemd/system/containerd.service 2>&1 | d
    echo "start.log:" | d
    tail -20 /var/log/hydra-docker/start.log 2>/dev/null | d
    # a container that lives a while, for the mounts
    cid=$(timeout 60 docker run -d busybox sleep 120 2>&1 | tail -1)
    echo "a container: $cid" | d
    for p in $(pgrep -x dockerd) $(pgrep -x containerd) $(pgrep containerd-shim); do
        echo "process $p $(cat /proc/$p/comm 2>/dev/null): mount namespace $(readlink /proc/$p/ns/mnt), parent $(awk '{print $4}' /proc/$p/stat 2>/dev/null): $(tr '\0' ' ' </proc/$p/cmdline 2>/dev/null)" | d
        grep -aE 'rootfs|native|overlay' /proc/$p/mountinfo 2>/dev/null | tail -4 | sed 's/^/    /' | d
    done
    timeout 20 docker rm -f "$cid" >/dev/null 2>&1
    # (the system manager's view: why docker.service or containerd.service changed state)
    grep -aE 'docker|containerd' /var/log/hydra-systemd/manager.log 2>/dev/null | tail -8 | sed 's/^/manager: /' | d
    journalctl -u docker.service --no-pager 2>/dev/null | tail -6 | sed 's/^/journal: /' | d
fi
if [ -z "$fail" ]; then echo "BOOTDOCKER PASS"; else echo "BOOTDOCKER FAIL:$fail"; fi
