#!/bin/bash
# wave15 GM: builds the macOS test programs without libSystem (tests/macos/rawmac.c,
# macstatic.c) with clang 15 and LLVM's Mach-O linker (ld64.lld 15), in Group M's build root
# (a copy of Group 11's) and Darling's ld64 (cctools-port, the only linker here that writes
# static Mach-O programs: ld64.lld has no -static), then embeds them into the Linux runner tests/linux/macrun_test.c and
# persona_test.c (Hydra's boot import takes only ELF files):
#   esp/bin/macrun.elf, esp/bin/persona.elf
#   wsl -d Ubuntu-20.04 -u root -e bash /mnt/e/os-98/tools/personality/build-mac-gm.sh
set -euo pipefail
export R=${R:-/opt/g15mroot}
HERE=$(cd "$(dirname "$0")" && pwd)
TREE=$(cd "$HERE/../.." && pwd)
W=/tmp/g15m-mac
bash "$HERE/g11root.sh" mount >/dev/null
rm -rf "$R$W" && mkdir -p "$R$W"
cp "$TREE"/tests/macos/rawmac.c "$TREE"/tests/macos/macstatic.c "$R$W/"
LD=/src/darling/build/src/external/cctools-port/cctools/ld64/src/x86_64-apple-darwin20-ld
# Linked high (a 16 TiB page zero: the image starts at 16 TiB, where PIE programs go): a non-PIE program at
# macOS's usual 4 GiB needs the 1 GiB slot 4, which is the kernel's on many machines (design
# 6.4; the loader then refuses it with ENOEXEC and a log line)
mkdir -p /opt/g15m-mac
cd /opt/g15m-mac
rm -f rawmac macstatic rawmac_bin.h macstatic_bin.h dyld_bin.h
if [ -x "$R$LD" ]; then
  chroot "$R" /usr/bin/env -i PATH=/usr/bin:/bin bash -euc "
    cd $W
    for p in rawmac macstatic; do
      clang-15 -target x86_64-apple-macos11 -ffreestanding -fno-stack-protector -fno-builtin -nostdlib -O1 -Wall -c \$p.c -o \$p.o
      $LD -static -e start -arch x86_64 -platform_version macos 11.0 11.0 -pagezero_size 0x100000000000 -o \$p \$p.o
    done
  "
  cp "$R$W/rawmac" "$R$W/macstatic" /opt/g15m-mac/
  xxd -i macstatic > macstatic_bin.h
else
  echo "no Darling ld64 yet: Group 11's rawmac only, no macstatic"
  cp /opt/g11work/mac-tests/rawmac /opt/g15m-mac/
fi
xxd -i rawmac > rawmac_bin.h
# The milestone (c) probe, only with GM_DYLD_PROBE=1 (the boot medium has little room left):
# Darling's dyld (gzip'd) and hello (scratch/gm_hello.sh builds hello)
D=$R/src/darling/build/src/external/dyld/dyld
rm -f dyld_bin.h hello_bin.h
if [ "${GM_DYLD_PROBE:-0}" = 1 ] && [ -f "$D" ] && [ -f hello ]; then
  gzip -9 -c "$D" > dyld && xxd -i dyld > dyld_bin.h && xxd -i hello > hello_bin.h
fi
gcc -O1 -w -pthread -I/opt/g15m-mac -DRAWMAC_H='"rawmac_bin.h"' -o "$TREE/esp/bin/persona.elf" "$TREE/tests/linux/persona_test.c"
gcc -O1 -w -I/opt/g15m-mac -o "$TREE/esp/bin/macrun.elf" "$TREE/tests/linux/macrun_test.c"
file rawmac "$TREE/esp/bin/persona.elf" "$TREE/esp/bin/macrun.elf"
