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
# (review 1: the upload goes into a fresh root-only directory (no other user can swap it
# between the checksum and the install), and the tool's own --help status (2) is checked,
# not hidden behind a pipe)
REMOTE="t=\$(sudo mktemp -d) && sudo tee \$t/new >/dev/null && [ \"\$(sudo sha256sum \$t/new | cut -d' ' -f1)\" = $SUM ] \
 && { [ ! -e /usr/local/sbin/hydra-sleep-test ] || cp /usr/local/sbin/hydra-sleep-test ~/hydra-sleep-test.old; } \
 && sudo install -m 755 \$t/new /usr/local/sbin/hydra-sleep-test; r=\$?; sudo rm -rf \$t; [ \$r = 0 ] \
 && { o=\$(sudo /usr/local/sbin/hydra-sleep-test --help 2>&1); h=\$?; printf '%s\\n' \"\$o\" | head -n 1; [ \$h = 2 ]; } \
 && command -v mcopy busctl python3"
"$TREE/tools/remote/nuc-run.sh" "${KOPT[@]}" "$HOST" "$REMOTE" < "$F" \
    && echo SLEEP-TEST-INSTALL-OK || { echo SLEEP-TEST-INSTALL-FAIL; exit 1; }
