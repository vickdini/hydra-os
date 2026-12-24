#!/bin/bash
# w27-c: checks with dockerd up (dockerloop W27C_DOCKER_EXTRA=dockerovl): the storage driver,
# the root mount a container gets, copy-up and whiteouts seen through `docker diff`, and the
# default seccomp profile in a container.
[ "${W26K_GUEST:-}" = 1 ] || { echo "$0: only in a test VM (vm-guest.sh)"; exit 1; }
ms() { local t=${EPOCHREALTIME/./}; echo $((t / 1000)); }
d() { timeout -k 10 120 docker "$@" 2>&1; }
echo "RESULT ovl storage driver: $(d info --format '{{.Driver}}')"
echo "RESULT ovl container root: $(d run --rm busybox sh -c 'grep " / / " /proc/self/mountinfo' | cut -d' ' -f4- | cut -c1-200)"
echo "RESULT ovl seccomp: $(d run --rm busybox grep -E '^(Seccomp|Seccomp_filters|NoNewPrivs):' /proc/self/status | tr -s '\n\t' '  ')"
d rm -f w27ct >/dev/null
d run --name w27ct busybox sh -c 'echo extra >> /etc/passwd; rm /bin/sed; mkdir /newdir; echo n > /newdir/f' >/dev/null
echo "RESULT ovl diff: $(d diff w27ct | sort | tr '\n' ' ')"
echo "RESULT ovl copy-up seen: $(d start -a w27ct >/dev/null; d cp w27ct:/etc/passwd - | tar -xO | tail -1)"
d rm -f w27ct >/dev/null
echo "RESULT ovl lower intact: $(d run --rm busybox sh -c 'tail -1 /etc/passwd; ls /bin/sed')"
t0=$(ms); n=0
for i in 1 2 3 4 5 6 7 8 9 10; do d run --rm busybox true >/dev/null && n=$((n+1)); done
echo "RESULT ovl busybox true ok $n/10 mean $(( ($(ms) - t0) / 10 )) ms"
