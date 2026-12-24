#!/bin/bash
# w27-c "pivot" phase: tests/containers/pivotthread.c (built into tests/containers/bin) in a
# private mount namespace, as dockerd runs.
URL=$1
[ "${W26K_GUEST:-}" = 1 ] || { echo "$0: only in a test VM (vm-guest.sh)"; exit 1; }
curl -sf "$URL/pivotthread" -o /tmp/pivotthread && chmod +x /tmp/pivotthread
unshare -m --propagation private /tmp/pivotthread 2>&1
