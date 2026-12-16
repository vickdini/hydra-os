#!/bin/bash
# diskio-test.sh SOURCE_DIR (Hydra 17-B): builds diskio-test.c against fusefat's source in
# SOURCE_DIR (unpacked, unpatched) twice, unpatched (orig) and patched by apply.py (hydra),
# runs both on fresh FAT32 images (256 MiB: 512-byte clusters, mkfs.fat's choice; 2 GiB:
# 4 KiB clusters, as on most sticks) and checks the patched runs' files with fsck.fat and
# mtools (mcopy) against the unpatched runs'. Needs gcc, dosfstools and mtools (no FUSE).
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
SRC=$(cd "${1:?usage: diskio-test.sh SOURCE_DIR}" && pwd)
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
for v in orig hydra; do
    cp -r "$SRC" "$W/$v"
    [ $v = orig ] || python3 "$HERE/apply.py" "$W/$v" >/dev/null
    gcc -O2 -I"$W/$v" -Wl,--wrap=pread -Wl,--wrap=pwrite -o "$W/t-$v" "$HERE/diskio-test.c" \
        "$W/$v/diskio.c" "$W/$v/ff.c" "$W/$v/ffunicode.c" "$W/$v/fftable.c"
done
for size in 256M 2G; do
    for v in orig hydra; do
        img=$W/$v-$size.img
        truncate -s $size "$img"
        mkfs.vfat -F 32 "$img" >/dev/null
        echo "$size $v: $("$W/t-$v" "$img" | tr '\n' ' ')"
        fsck.fat -n "$img" >/dev/null || { echo "DISKIO-TEST FAIL: fsck.fat on the $v $size image"; exit 1; }
        if [ $v = hydra ]; then
            # a failing device: on a copy (review 1, sticky write error)
            cp "$img" "$W/fail.img"
            r=$("$W/t-$v" "$W/fail.img" fail | tail -1)
            echo "$size $v fail: $r"
            [ "$r" = "DISKIO FAILTEST OK" ] || { echo "DISKIO-TEST FAIL: failing device ($size)"; exit 1; }
            rm -f "$W/fail.img"
        fi
        mkdir "$W/$v-$size.out"
        MTOOLS_SKIP_CHECK=1 mcopy -s -i "$img" ::big.bin ::d ::s01 ::s49 "$W/$v-$size.out/"
        rm -f "$img"
    done
    diff -r "$W/orig-$size.out" "$W/hydra-$size.out" || { echo "DISKIO-TEST FAIL: files differ ($size)"; exit 1; }
done
echo "DISKIO-TEST OK"
