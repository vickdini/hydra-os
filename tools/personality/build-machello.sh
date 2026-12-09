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
bash "$HERE/build-mac-hello.sh"
bash "$HERE/make-macos-root.sh" $R/tmp/gn-hello/hello $R/tmp/gn-hello/macthreads
gcc -O1 -Wall -DROOT_TGZ="\"$R/tmp/macos-root.tar.gz\"" -o "$TREE/esp/bin/machello.elf" "$TREE/tests/linux/machello_test.c"
ls -la "$TREE/esp/bin/machello.elf"
