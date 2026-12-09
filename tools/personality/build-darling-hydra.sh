#!/bin/bash
# wave15 GN: Darling's dyld and libSystem for Hydra (milestone c): libsystem_kernel from XNU
# libsyscall's real stubs, no Linux emulation (darling-hydra.py lists the changes). Builds in
# Group M's build root (/opt/g15mroot: Ubuntu 22.04, clang 15, Darling 2649752 with submodules)
# into its own build directory /src/darling/build-hydra (15-M's build/ stays as it is).
#
#   wsl -d Ubuntu-20.04 -u root -e bash /mnt/e/os-101/tools/personality/build-darling-hydra.sh [configure|build|TARGETS...]
#
# configure  apply darling-hydra.py, cmake -DHYDRA=ON (only if there is no build.ninja yet)
# build      (default) configure if needed, then ninja the targets milestone (c) needs
# Log: /opt/g15mroot/src/darling/build-hydra/gn-build.log. nice 19, ionice idle, -j3.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
export R=${R:-/opt/g15mroot}
bash "$HERE/g11root.sh" mount >/dev/null
python3 "$HERE/darling-hydra.py" "$R/src/darling"
for t in clang clang++ ld.lld llvm-ar llvm-nm llvm-objcopy llvm-ranlib llvm-strip llvm-tblgen; do
    v=$(ls "$R/usr/bin/$t-15" 2>/dev/null || true)
    [ -n "$v" ] && ln -sf "/usr/bin/$t-15" "$R/usr/local/bin/$t"
done
step=${1:-build}
# (libobjc and libresolv: libSystem links their first-pass stubs; dyld loads the real ones)
TARGETS="src/external/dyld/dyld src/external/libsystem/libSystem.B.dylib src/external/objc4/runtime/libobjc.A.dylib src/external/libresolv/libresolv.9.dylib"
if [ $# -gt 0 ] && [ "$step" != build ] && [ "$step" != configure ]; then TARGETS="$*"; step=build; fi
chroot "$R" /usr/bin/env -i HOME=/root PATH=/usr/local/bin:/usr/bin:/bin bash -euc "
  cd /src/darling && mkdir -p build-hydra && cd build-hydra
  if [ ! -f build.ninja ] || [ $step = configure ]; then
    nice -n 19 cmake .. -G Ninja -DCMAKE_BUILD_TYPE=Release -DTARGET_i386=OFF -DHYDRA=ON \
       -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ > gn-cfg.log 2>&1 || { tail -30 gn-cfg.log; exit 1; }
    echo configured
  fi
  if [ $step = build ]; then
    start=\$(date +%s)
    rc=0
    nice -n 19 ionice -c3 ninja -j3 -k 0 $TARGETS > gn-build.log 2>&1 || rc=\$?
    echo \"ninja rc=\$rc after \$(( (\$(date +%s) - start) / 60 )) min\" | tee -a gn-build.log
    exit \$rc
  fi
"
