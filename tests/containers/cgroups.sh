#!/bin/bash
# w27-c: the cgroup v2 memory and pids controllers, enforced (run by dockerloop.sh through
# W27C_DOCKER_EXTRA=cgroups, with dockerd up). First by hand in a group of its own, then with
# `docker run --memory` and `--pids-limit`. Lines starting with RESULT are the verdicts.
URL=$1
[ "${W26K_GUEST:-}" = 1 ] || { echo "$0: only in a test VM (vm-guest.sh)"; exit 1; }
C=/sys/fs/cgroup
G=$C/w27c
echo "root controllers: $(cat $C/cgroup.controllers) subtree: $(cat $C/cgroup.subtree_control)"
echo "+memory +pids +cpu" > $C/cgroup.subtree_control; echo "enable rc=$? subtree now: $(cat $C/cgroup.subtree_control)"
rmdir $G/a $G 2>/dev/null; mkdir -p $G
echo "files: $(ls $G 2>&1 | tr '\n' ' ') memory.max=$(cat $G/memory.max) pids.max=$(cat $G/pids.max) cpu.max=$(cat $G/cpu.max) cpu.weight=$(cat $G/cpu.weight)"
echo "nested without +memory in w27c: $(mkdir -p $G/a; cat $G/a/memory.max 2>&1 | head -1)"; rmdir $G/a
# memory: 32 MiB, a shell that grows a 100 MB string
echo 32M > $G/memory.max; echo "memory.max: $(cat $G/memory.max)"
bash -c "echo \$\$ > $G/cgroup.procs; x=\$(head -c 100000000 /dev/zero | tr '\\0' a); echo grew \${#x}" > /tmp/cg-mem.out 2>&1
rc=$?
echo "RESULT memory.max 32M: 100 MB allocation rc=$rc ($(head -c 100 /tmp/cg-mem.out | tr '\n' ' ')) events: $(tr '\n' ' ' < $G/memory.events) peak $(cat $G/memory.peak)"
echo max > $G/memory.max
bash -c "echo \$\$ > $G/cgroup.procs; x=\$(head -c 20000000 /dev/zero | tr '\\0' a); echo grew \${#x}; cat $G/memory.current" > /tmp/cg-mem2.out 2>&1
echo "RESULT memory.max max: 20 MB allocation rc=$? ($(tr '\n' ' ' < /tmp/cg-mem2.out | cut -c1-100))"
# pids: 8 tasks; 20 sleeps asked for
echo 8 > $G/pids.max
bash -c "echo \$\$ > $G/cgroup.procs; n=0; for i in \$(seq 1 20); do sleep 3 & [ \$? = 0 ] && n=\$((n+1)); done; echo current \$(cat $G/pids.current); wait" > /tmp/cg-pids.out 2>&1
echo "RESULT pids.max 8: $(grep -c -i 'fork\|resource' /tmp/cg-pids.out) forks refused, $(grep current /tmp/cg-pids.out) events: $(cat $G/pids.events) peak $(cat $G/pids.peak)"
echo max > $G/pids.max
# cgroup.kill
bash -c "echo \$\$ > $G/cgroup.procs; exec sleep 60" & k=$!
sleep 1; echo 1 > $G/cgroup.kill; sleep 1
kill -0 $k 2>/dev/null && echo "RESULT cgroup.kill: still alive" || echo "RESULT cgroup.kill: killed"
wait $k 2>/dev/null
sleep 1; rmdir $G && echo "group removed"
# Docker
echo "docker info: $(timeout -k 10 20 docker info 2>&1 | grep -E 'Cgroup|WARNING' | tr '\n' ';' | cut -c1-400)"
timeout -k 10 120 docker run --name w27cmem --memory 64m --memory-swap 64m busybox sh -c 'cat /sys/fs/cgroup/memory.max /sys/fs/cgroup/memory.swap.max 2>&1 | tr "\n" " "; x=$(head -c 200000000 /dev/zero | tr "\0" a); echo grew ${#x}' > /tmp/d-mem.out 2>&1
rc=$?
echo "RESULT docker --memory 64m: 200 MB allocation rc=$rc ($(tr '\n' ' ' < /tmp/d-mem.out | cut -c1-200)) OOMKilled=$(docker inspect -f '{{.State.OOMKilled}}' w27cmem 2>&1)"
docker rm -f w27cmem >/dev/null 2>&1
timeout -k 10 120 docker run --rm --memory 256m busybox sh -c 'x=$(head -c 50000000 /dev/zero | tr "\0" a); echo grew ${#x}' > /tmp/d-mem2.out 2>&1
echo "RESULT docker --memory 256m: 50 MB allocation rc=$? ($(tr '\n' ' ' < /tmp/d-mem2.out | cut -c1-100))"
timeout -k 10 120 docker run --rm --pids-limit 10 busybox sh -c 'cat /sys/fs/cgroup/pids.max; for i in $(seq 1 30); do sleep 3 & done; cat /sys/fs/cgroup/pids.current; wait' > /tmp/d-pids.out 2>&1
echo "RESULT docker --pids-limit 10: rc=$? $(grep -c -i 'fork\|resource' /tmp/d-pids.out) forks refused ($(tr '\n' ' ' < /tmp/d-pids.out | cut -c1-200))"
timeout -k 10 60 docker run --rm --cpus 0.5 --cpu-shares 512 busybox cat /sys/fs/cgroup/cpu.max /sys/fs/cgroup/cpu.weight > /tmp/d-cpu.out 2>&1
echo "RESULT docker --cpus 0.5: rc=$? ($(tr '\n' ' ' < /tmp/d-cpu.out | cut -c1-100))"
