#!/bin/bash
# Host tests of the systemd user stand-in (wave 22, 22-S).
#   unit:        tests/hydra-systemd-user/sdunit_test.c (unit-file parser, specifiers,
#                time spans, command lines, environment files, Restart=, ordering)
#   integration: tests/hydra-systemd-user/integration.sh, only when the Ubuntu 26.04
#                chroot /opt/u2604 is there (real systemctl 259 against the stand-in)
# Run from WSL as root:  bash tests/hydra-systemd-user/run.sh
set -e
cd "$(dirname "$0")/../.."
OUT=$(mktemp -d /tmp/w22s-unit.XXXXXX)
trap 'rm -rf "$OUT"' EXIT
gcc -O1 -g -Wall -Wextra -Wno-unused-parameter -Wno-unused-function -Wno-sign-compare -Wno-format-truncation \
    -fsanitize=address,undefined -o "$OUT/sdunit_test" tests/hydra-systemd-user/sdunit_test.c
"$OUT/sdunit_test"
if [ -x /opt/u2604/usr/bin/systemctl ] && [ "$(id -u)" = 0 ] && [ "${SKIP_INTEGRATION:-0}" != 1 ]; then
    bash tests/hydra-systemd-user/integration.sh
else
    echo "integration: skipped (needs root and /opt/u2604)"
fi
