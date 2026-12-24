#!/bin/bash
# w27-c: what a container sees of its control group (cgroup namespace, /sys/fs/cgroup)
timeout -k 10 60 docker run --rm --memory 64m busybox sh -c 'echo "cg: $(cat /proc/self/cgroup) ns: $(readlink /proc/self/ns/cgroup) host-ns? mnt: $(grep cgroup /proc/self/mountinfo)"; ls /sys/fs/cgroup | head; cat /sys/fs/cgroup/cgroup.procs; cat /sys/fs/cgroup/cgroup.controllers; cat /sys/fs/cgroup/memory.max' 2>&1 | head -20
echo "host: $(readlink /proc/self/ns/cgroup) docker groups: $(ls /sys/fs/cgroup/docker 2>&1 | head -3 | tr '\n' ' ')"
