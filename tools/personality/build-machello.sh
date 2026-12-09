#!/bin/bash
# Hydra OS (wave15 GN): the suite's milestone (c) test, esp/bin/machello.elf: builds hello and
# macthreads (build-mac-hello.sh), the macOS root with them (make-macos-root.sh), and the
# Linux runner tests/linux/machello_test.c carrying that root (.incbin). Run as root in WSL:
#   bash /mnt/e/<tree>/tools/personality/build-machello.sh
# Suite: run as root in the Ubuntu root (`sudo ./machello`), wants "MACHELLO PASS", rc 0.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
TREE=$(cd "$HERE/../.." && pwd)
R=${R:-/opt/g15mroot}
# wave15 GO: the mach-server, workqueue and signal tests, and milestone d's tools (Darling's
# bash as /bin/bash and /bin/sh, ls, cat, echo, env from the -DHYDRA=ON build)
# MACOS_TGZ_DIR (see make-macos-root.sh): where the root tarball goes, default /tmp
export EXTRA="macthreads macipc macdispatch macsignals"
bash "$HERE/build-mac-hello.sh"
B=$R/src/darling/build-hydra/src/external
G=$R${MACOS_TGZ_DIR:-/tmp}/gn-hello
bash "$HERE/make-macos-root.sh" $G/hello $G/macthreads $G/macipc $G/macdispatch $G/macsignals $B/bash/bash $B/file_cmds/ls $B/text_cmds/cat     $B/shell_cmds/echo $B/shell_cmds/env
gcc -O1 -Wall -DROOT_TGZ="\"$R${MACOS_TGZ_DIR:-/tmp}/macos-root.tar.gz\"" -o "$TREE/esp/bin/machello.elf" "$TREE/tests/linux/machello_test.c"
ls -la "$TREE/esp/bin/machello.elf"
