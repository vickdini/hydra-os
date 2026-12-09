#!/bin/bash
# Hydra OS (wave15 GN): builds tests/macos/hello.c (milestone c: dynamic, dyld + libSystem)
# against Darling's SDK with the -DHYDRA=ON build's ld64, in the build root. Output:
# /opt/g15mroot/tmp/gn-hello/hello (and EXTRA programs, default macthreads); with
# MACOS_TGZ_DIR=/tmp/NAME in NAME/gn-hello instead (wave15 GO). Run as root in WSL.
set -euo pipefail
export R=${R:-/opt/g15mroot}
HERE=$(cd "$(dirname "$0")" && pwd)
bash "$HERE/g11root.sh" mount >/dev/null
H=${MACOS_TGZ_DIR:-/tmp}/gn-hello
mkdir -p $R$H && cp "$HERE/../../tests/macos/"*.c $R$H/
chroot $R /usr/bin/env -i PATH=/usr/bin:/bin H=$H EXTRA="${EXTRA:-macthreads macipc macdispatch macsignals}" bash -euc '
  SDK=/src/darling/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk
  LD=/src/darling/build-hydra/src/external/cctools-port/cctools/ld64/src/x86_64-apple-darwin20-ld
  cd $H
  for p in hello ${EXTRA:-}; do
    clang-15 -target x86_64-apple-macos11 -isysroot $SDK -O1 -c $p.c -o $p.o
    $LD -arch x86_64 -platform_version macos 11.0 11.0 -syslibroot $SDK -L$SDK/usr/lib -lSystem -o $p $p.o
  done
  ls -la hello ${EXTRA:-}
'
