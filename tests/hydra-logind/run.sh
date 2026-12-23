#!/bin/bash
# Host tests of hydra-logind's sleep logic (wave 26, 26-P): tests/hydra-logind/logind_test.c.
# Run from WSL (needs gcc and libdbus-1-dev):  bash tests/hydra-logind/run.sh
set -e
cd "$(dirname "$0")/../.."
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
gcc -O1 -g -Wall -Wno-unused-function -fsanitize=address,undefined -o "$T/logind_test" tests/hydra-logind/logind_test.c \
    -I/usr/include/dbus-1.0 -I/usr/lib/x86_64-linux-gnu/dbus-1.0/include -ldbus-1
"$T/logind_test"
