#!/bin/bash
# w27-f "dockertime" phase (tests/containers/vm-docker.sh dockertime): where `docker run --rm
# hello-world` spends its time (9.3 s on the NUC's SSD, about 2 s in the VM). Starts the
# daemons as the Docker integration does (hydra-docker-start, dockerd --debug), then:
#   1. W27F_RUNS timed runs (default 5);
#   2. one run with the client's phases from dockerd's debug log (create, start, wait, rm:
#      the API requests' times);
# With W27F_WAIT=1 the timed runs wait for /tmp/w27f-go (the Hydra console starts `linux prof`
# first: the system calls' counts and kernel times of exactly those runs). (strace -f on
# dockerd hung at its detach on Hydra: not used.)
#   3. a small fsync probe: 20 x (write 4 KiB + fsync) to a new file and 20 fsyncs of a file
#      with nothing new (what one commit costs on this disk).
URL=$1
[ "${W26K_GUEST:-}" = 1 ] || { echo "$0: only in a test VM (vm-guest.sh)"; exit 1; }
N=${W27F_RUNS:-5}
L=/var/log/w27f
mkdir -p $L /etc/docker
ms() { local t=${EPOCHREALTIME/./}; echo $((t / 1000)); }
rm -f /run/containerd/containerd.sock /var/run/docker.pid /run/docker.sock
curl -sf "$URL/install-services.sh" -o /tmp/install-services.sh && bash /tmp/install-services.sh docker 2>&1 | tail -1
echo "daemon.json: $(tr -d '\n ' < /etc/docker/daemon.json)"
t0=$(ms)
/usr/local/sbin/hydra-docker-start --containerd=/run/containerd/containerd.sock --debug >$L/dockerd.log 2>&1 &
for _ in $(seq 1 90); do timeout -k 10 5 docker version >/dev/null 2>&1 && break; sleep 1; done
echo "dockerd up after $(( $(ms) - t0 )) ms"
for try in 1 2 3; do timeout -k 10 120 docker pull hello-world >/tmp/pull.out 2>&1 && break; sleep 2; done
echo "pull: $(tail -1 /tmp/pull.out)"
timeout -k 10 60 docker run --rm hello-world >/dev/null 2>&1
echo "warm-up run rc=$?"
if [ "${W27F_WAIT:-}" = 1 ]; then
    echo "WAITING for /tmp/w27f-go"
    for _ in $(seq 1 600); do [ -e /tmp/w27f-go ] && break; sleep 0.5; done
fi
sum=0
for i in $(seq 1 $N); do
    t0=$(ms)
    timeout -k 10 120 docker run --rm hello-world >/tmp/hw.out 2>&1
    rc=$?
    t=$(( $(ms) - t0 ))
    sum=$((sum + t))
    echo "RESULT run $i rc=$rc $t ms"
done
echo "RESULT mean $((sum / N)) ms over $N runs"

# 2. the API requests of one run, from dockerd's debug log
mark=$(wc -l < $L/dockerd.log)
t0=$(ms)
timeout -k 10 120 docker run --rm hello-world >/dev/null 2>&1
echo "RESULT logged run $(( $(ms) - t0 )) ms; dockerd's requests and events:"
tail -n +$((mark + 1)) $L/dockerd.log | grep -aE 'Calling (POST|GET|DELETE)|level=(info|warning|error)|event|spec|shim|task' | sed -E 's/^time="([^"]*)".*msg="([^"]*)".*/\1 \2/' | cut -c1-200 | head -60

# 3. the fsync probe
cat > /tmp/fsprobe.py <<'EOF'
import os, time
d = "/var/lib/w27f-probe"
os.makedirs(d, exist_ok=True)
f = os.open(d + "/f", os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o644)
t = []
for i in range(20):
    os.write(f, b"x" * 4096)
    a = time.monotonic(); os.fsync(f); t.append(time.monotonic() - a)
print("RESULT fsync after a 4 KiB write: mean %.1f ms, max %.1f ms" % (sum(t) / len(t) * 1e3, max(t) * 1e3))
t = []
for i in range(20):
    a = time.monotonic(); os.fsync(f); t.append(time.monotonic() - a)
print("RESULT fsync with nothing new: mean %.1f ms, max %.1f ms" % (sum(t) / len(t) * 1e3, max(t) * 1e3))
t = []
for i in range(20):
    a = time.monotonic(); os.write(f, b"y" * 4096); os.fdatasync(f); t.append(time.monotonic() - a)
print("RESULT write+fdatasync: mean %.1f ms" % (sum(t) / len(t) * 1e3))
os.close(f)
EOF
python3 /tmp/fsprobe.py
docker ps -a 2>&1 | head -3
echo "DOCKERTIME DONE"
