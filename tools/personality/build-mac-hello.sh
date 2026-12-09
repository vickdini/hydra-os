#!/bin/bash
# Hydra OS (wave15 GN): builds tests/macos/hello.c (milestone c: dynamic, dyld + libSystem)
# against Darling's SDK with the -DHYDRA=ON build's ld64, in the build root. Output:
# /opt/g15mroot/tmp/gn-hello/hello (and EXTRA programs, default macthreads). Run as root in WSL.
set -euo pipefail
export R=${R:-/opt/g15mroot}
HERE=$(cd "$(dirname "$0")" && pwd)
bash "$HERE/g11root.sh" mount >/dev/null
mkdir -p $R/tmp/gn-hello && cp "$HERE/../../tests/macos/"*.c $R/tmp/gn-hello/
chroot $R /usr/bin/env -i PATH=/usr/bin:/bin EXTRA="${EXTRA:-macthreads macipc macdispatch macsignals}" bash -euc '
  SDK=/src/darling/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk
  LD=/src/darling/build-hydra/src/external/cctools-port/cctools/ld64/src/x86_64-apple-darwin20-ld
  cd /tmp/gn-hello
  for p in hello ${EXTRA:-}; do
    clang-15 -target x86_64-apple-macos11 -isysroot $SDK -O1 -c $p.c -o $p.o
    $LD -arch x86_64 -platform_version macos 11.0 11.0 -syslibroot $SDK -L$SDK/usr/lib -lSystem -o $p $p.o
  done
  ls -la hello ${EXTRA:-}
'
