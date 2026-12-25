#!/bin/bash
# w27-a: puts hydra-sleep-test (tools/remote/root/usr/local/sbin) on a Hydra machine over SSH
# and checks it runs (its --help); the old copy, if any, is kept as hydra-sleep-test.old in
# ~hydra-lab. Run from the tree (WSL or Linux with ssh); see docs/sleep-power.md section 12.
#
#   nuc-sleep-test-install.sh [-k KEY] [-K KNOWN_HOSTS] HOST
#
# Ends with SLEEP-TEST-INSTALL-OK (exit 0) or SLEEP-TEST-INSTALL-FAIL.
set -u
KOPT=()
while getopts "k:K:" o; do case $o in k|K) KOPT+=(-$o "$OPTARG") ;; *) exit 2 ;; esac; done
shift $((OPTIND - 1))
[ $# -ge 1 ] || { sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
HOST=$1
TREE=$(cd "$(dirname "$0")/../.." && pwd)
F=$TREE/tools/remote/root/usr/local/sbin/hydra-sleep-test
SUM=$(sha256sum "$F" | cut -d' ' -f1)
"$TREE/tools/remote/nuc-run.sh" "${KOPT[@]}" "$HOST" "cat > /tmp/hydra-sleep-test.new && [ \$(sha256sum /tmp/hydra-sleep-test.new | cut -d' ' -f1) = $SUM ] && { [ -e /usr/local/sbin/hydra-sleep-test ] && cp /usr/local/sbin/hydra-sleep-test ~/hydra-sleep-test.old; sudo install -m 755 /tmp/hydra-sleep-test.new /usr/local/sbin/hydra-sleep-test; } && rm -f /tmp/hydra-sleep-test.new && sudo hydra-sleep-test --help | head -n 1 && command -v mcopy busctl python3" < "$F" \
    && echo SLEEP-TEST-INSTALL-OK || { echo SLEEP-TEST-INSTALL-FAIL; exit 1; }
