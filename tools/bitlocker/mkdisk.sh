#!/bin/bash
# w20-k: one GPT disk with cryptsetup's BitLocker test images as partitions (for check.sh in a
# Hydra VM). Run as root in WSL, with the images from
# https://gitlab.com/cryptsetup/cryptsetup/-/raw/main/tests/bitlk-images.tar.xz extracted:
#   bash tools/bitlocker/mkdisk.sh IMAGES_DIR OUT.raw
# Each partition's GPT name is its image's name; the last partition, "bitlk-conf", holds
# images.conf (the passwords, recovery keys, UUIDs and SHA-256 sums the images were made with).
# (GPT names hold 36 characters: "bitlk-partially-encrypted-" is shortened to "bitlk-partial-".)
set -e
IMG=$1; OUT=$2
[ -f "$IMG/images.conf" ] && [ -n "$OUT" ] || { echo "usage: mkdisk.sh IMAGES_DIR OUT.raw"; exit 2; }
NAMES="bitlk-aes-cbc-128 bitlk-aes-cbc-256 bitlk-aes-xts-128 bitlk-aes-xts-256 bitlk-aes-cbc-elephant-128
bitlk-aes-cbc-elephant-256 bitlk-togo-aes-cbc-128 bitlk-togo-aes-xts-128 bitlk-aes-cbc-128-4k bitlk-aes-xts-128-4k
bitlk-aes-xts-128-unicode bitlk-aes-xts-128-two-recovery bitlk-aes-xts-128-new-entry bitlk-partially-encrypted-aes-cbc-128"
# (14 images and the conf: a SCSI disk's devices have 15 partition numbers)
total=2 # MiB: the GPT at both ends
for n in $NAMES; do total=$((total + ($(stat -c %s $IMG/$n.img) + 1048575) / 1048576)); done
total=$((total + 2))
rm -f "$OUT"; truncate -s ${total}M "$OUT"
{ echo "label: gpt"; for n in $NAMES; do echo "size=$((($(stat -c %s $IMG/$n.img) + 1048575) / 1048576))MiB, type=EBD0A0A2-B9E5-4433-87C0-68B6B72699C7, name=${n/bitlk-partially-encrypted-/bitlk-partial-}"; done
  echo "size=1MiB, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, name=bitlk-conf"; } | sfdisk -q "$OUT"
i=0
while read -r start name; do
  i=$((i + 1))
  if [ "$name" = bitlk-conf ]; then src=$IMG/images.conf; else src=$IMG/${name/bitlk-partial-/bitlk-partially-encrypted-}.img; fi
  dd if="$src" of="$OUT" bs=512 seek=$start conv=notrunc status=none
done < <(sfdisk -J "$OUT" | python3 -c 'import json,sys; [print(p["start"], p["name"]) for p in json.load(sys.stdin)["partitiontable"]["partitions"]]')
echo "$OUT: $i partitions, ${total} MiB"
