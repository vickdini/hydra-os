#!/bin/bash
# Hydra OS (wave15 GN): the /macos root for Hydra's macOS personality: dyld, libSystem and
# every dylib it loads (the dependency closure), from the -DHYDRA=ON Darling build
# (tools/personality/build-darling-hydra.sh), plus the test programs given as arguments
# (copied into /macos/bin). Output: /opt/g15mroot/tmp/macos-root.tar.gz (and the tree beside
# it); with MACOS_TGZ_DIR=/tmp/NAME (a path in the build root) everything goes there instead,
# so a work-in-progress build does not overwrite the shared tarball (wave15 GO). Run as root
# in WSL:
#   bash /mnt/e/os-101/tools/personality/make-macos-root.sh [PROGRAM...]
# Only open-source Darling builds go in (no Apple binaries).
set -euo pipefail
export R=${R:-/opt/g15mroot}
HERE=$(cd "$(dirname "$0")" && pwd)
bash "$HERE/g11root.sh" mount >/dev/null
D=${MACOS_TGZ_DIR:-/tmp}
mkdir -p $R$D
OUT=$D/macos-root
[ $# -gt 0 ] && rm -rf $R$D/macos-progs
for p in "$@"; do mkdir -p $R$D/macos-progs && cp "$p" $R$D/macos-progs/; done
chroot $R /usr/bin/env -i PATH=/usr/lib/llvm-15/bin:/usr/bin:/bin OUT=$OUT D=$D bash -euo pipefail -c '
B=/src/darling/build-hydra
OD=llvm-objdump-15; command -v $OD >/dev/null || OD=llvm-objdump
rm -rf $OUT && mkdir -p $OUT/usr/lib $OUT/bin $OUT/tmp $OUT/dev $OUT/etc
# install name -> built file
declare -A FILE
while IFS= read -r f; do
  id=$($OD --macho --dylib-id "$f" 2>/dev/null | sed -n 2p | tr -d "[:space:]")
  [ -n "$id" ] && [ -z "${FILE[$id]:-}" ] && FILE[$id]=$f
done < <(find $B/src -name "*.dylib" -type f -not -path "*/CMakeFiles/*" -not -name "*_firstpass*")
FILE[/usr/lib/dyld]=$B/src/external/dyld/dyld
declare -A DONE
queue=(/usr/lib/dyld /usr/lib/libSystem.B.dylib)
for p in $D/macos-progs/*; do [ -f "$p" ] && cp "$p" $OUT/bin/ && queue+=("prog:$p"); done
missing=0
while [ ${#queue[@]} -gt 0 ]; do
  n=${queue[0]}; queue=("${queue[@]:1}")
  [ -n "${DONE[$n]:-}" ] && continue
  DONE[$n]=1
  if [[ $n == prog:* ]]; then f=${n#prog:}
  else
    f=${FILE[$n]:-}
    if [ -z "$f" ]; then echo "MISSING $n"; missing=$((missing+1)); continue; fi
    mkdir -p "$OUT$(dirname "$n")"; cp "$f" "$OUT$n"
  fi
  while IFS= read -r d; do
    d=$(echo "$d" | sed -e "s/^[[:space:]]*//" -e "s/ (compatibility.*//")
    [ -n "$d" ] && [[ $d == /* ]] && queue+=("$d")
  done < <($OD --macho --dylibs-used "$f" 2>/dev/null | tail -n +2)
done
# wave15 GO: the Darling bash is /bin/sh too, as sh it keeps to POSIX
[ -f $OUT/bin/bash ] && [ ! -e $OUT/bin/sh ] && ln -s bash $OUT/bin/sh
echo "dylibs: $(find $OUT -name "*.dylib" | wc -l), missing: $missing"
cd $OUT && tar --owner=0 --group=0 -czf $D/macos-root.tar.gz . && (cd $D && sha256sum macos-root.tar.gz > macos-root.tar.gz.sha256) && ls -la $D/macos-root.tar.gz && du -sh $OUT
'
