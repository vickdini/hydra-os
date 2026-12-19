#!/bin/bash
# w20-k: cryptsetup's BitLocker test images on a disk made by mkdisk.sh, checked in Hydra
# (run as root in the Ubuntu chroot): for every image
# - blkid and the kernel's udev record (/run/udev/data) call the partition BitLocker, usage crypto;
# - bitlkOpen (read-only) with the password and with the recovery key: the decrypted volume's
#   SHA-256 and file system UUID are the ones the image was made with, the dm device's udev
#   record names the file system inside; the mapping closes again;
# - a wrong password is refused (cryptsetup's rc 2 "No key available"; rc 1 for the Elephant
#   images, whose wrong-password path in libcryptsetup ends with "wrong or missing
#   parameters"), and no mapping is left;
# then (unless --ro), read-write: bitlk-togo-aes-xts-128, bitlk-aes-xts-128 and
# bitlk-aes-cbc-elephant-256 formatted inside the mapping (FAT, NTFS with mkntfs, FAT), a file
# written, closed, opened again and read back.
# (The file systems inside cryptsetup's images are not usable, here or on Linux: in the
# decrypted data cryptsetup's own SHA-256 sums describe, MFT record 1 of each NTFS is not a FILE
# record, and the To Go images' FAT root directories are garbage to fsck.vfat.)
# Every image's decrypted data is checked first, so the writes change nothing checked.
# Prints "BITLK: PASSED" or "BITLK: FAILED (n)".
fails=0
fail() { echo "  FAIL: $*"; fails=$((fails + 1)); }
# partitions and their GPT names (blkid reads them from the disk)
parts() { for d in /dev/sd[a-z][0-9]*; do echo "$d $(blkid -p -o value -s PART_ENTRY_NAME $d 2>/dev/null)"; done; }
DISK=$(parts | awk '$2 == "bitlk-conf" {print $1}')
[ -n "$DISK" ] || { echo "no bitlk-conf partition"; echo "BITLK: FAILED (1)"; exit 1; }
CONF=$(tr -d '\000' < "$DISK")
val() { echo "$CONF" | awk -v s="[$1]" -v k="$2=" '$0 == s {on=1; next} /^\[/ {on=0} on && index($0, k) == 1 {print substr($0, length(k) + 1); exit}'; }
udev() { local mm; mm=$(stat -L -c '%t:%T' "$1"); printf 'b%d:%d' 0x${mm%:*} 0x${mm#*:}; }
MAP=hydra-bitlk
cryptsetup close $MAP 2>/dev/null
n=0
while read -r dev name; do
  case "$name" in bitlk-conf|"") continue;; esac
  n=$((n + 1))
  name=${name/bitlk-partial-/bitlk-partially-encrypted-}
  PW=$(val $name PW); RP=$(val $name RP); UUID=$(val $name UUID); SHA=$(val $name SHA256SUM)
  t=$(blkid -p -o value -s TYPE "$dev")
  [ "$t" = BitLocker ] || fail "$name: blkid TYPE '$t'"
  rec=/run/udev/data/$(udev "$dev")
  grep -q '^E:ID_FS_TYPE=BitLocker$' $rec && grep -q '^E:ID_FS_USAGE=crypto$' $rec || fail "$name: udev record $rec: $(grep ID_FS $rec | tr '\n' ' ')"
  if [ -z "$SHA" ]; then
    # partially encrypted (or encrypt on write): cryptsetup refuses it
    printf '%s' "$PW" | cryptsetup bitlkOpen -r "$dev" $MAP >/tmp/bitlk.err 2>&1 && { fail "$name: opened"; cryptsetup close $MAP; }
    echo "  $name: refused as expected ($(head -1 /tmp/bitlk.err))"
    continue
  fi
  keys=""
  [ -n "$PW" ] && keys="$keys pw"
  [ -n "$RP" ] && keys="$keys rp"
  [ -n "$keys" ] || keys=" clear"
  for k in $keys; do
    case $k in pw) P=$PW;; rp) P=$RP;; clear) P=;; esac
    t0=$(date +%s.%N)
    if ! printf '%s' "$P" | cryptsetup bitlkOpen -r "$dev" $MAP >/tmp/bitlk.err 2>&1; then
      fail "$name ($k): bitlkOpen: $(cat /tmp/bitlk.err)"; continue
    fi
    t1=$(date +%s.%N)
    u=$(blkid -p -o value -s UUID /dev/mapper/$MAP)
    s=$(sha256sum < /dev/mapper/$MAP | cut -d' ' -f1)
    t2=$(date +%s.%N)
    drec=/run/udev/data/$(udev /dev/mapper/$MAP)
    fs=$(sed -n 's/^E:ID_FS_TYPE=//p' $drec)
    du=$(sed -n 's/^E:ID_FS_UUID=//p' $drec)
    grep -q '^E:DM_UUID=CRYPT-BITLK-' $drec || fail "$name ($k): no DM_UUID CRYPT-BITLK- in $drec"
    st=$(cryptsetup status $MAP | sed -n 's/^ *cipher: *//p')
    cryptsetup close $MAP || fail "$name ($k): close"
    [ "$u" = "$UUID" ] || fail "$name ($k): UUID $u, want $UUID"
    [ "$s" = "$SHA" ] || fail "$name ($k): SHA-256 $s, want $SHA"
    [ "${du^^}" = "${UUID^^}" ] || fail "$name ($k): udev ID_FS_UUID '$du', want $UUID"
    echo "  $name ($k): $st, $fs $u, open $(echo "$t1 - $t0" | bc) s, read $(echo "$t2 - $t1" | bc) s"
  done
  if [ -n "$PW" ]; then
    printf 'wrong' | cryptsetup bitlkOpen -r "$dev" $MAP >/tmp/bitlk.err 2>&1
    rc=$?
    case $rc in 1|2) ;; *) fail "$name: wrong password rc $rc: $(cat /tmp/bitlk.err)";; esac
    [ -e /dev/mapper/$MAP ] && { fail "$name: a mapping after a wrong password"; cryptsetup close $MAP; }
  fi
done < <(parts)
[ $n -ge 14 ] || fail "only $n images found"
# Read-write: a file written on the volume inside, read back after closing and opening again
rw() { # rw IMAGE PASSWORD MKFS(or "") TYPE
  local dev M=/tmp/bitlk-mnt
  dev=$(parts | awk -v n=$1 '$2 == n {print $1}')
  mkdir -p $M
  printf '%s' "$2" | cryptsetup bitlkOpen "$dev" $MAP || { fail "$1: rw open"; return; }
  [ -n "$3" ] && { $3 /dev/mapper/$MAP >/tmp/bitlk.err 2>&1 || fail "$1: $3: $(tail -2 /tmp/bitlk.err)"; }
  mount -t $4 /dev/mapper/$MAP $M || { fail "$1: mount $4"; cryptsetup close $MAP; return; }
  head -c 3000000 /dev/urandom > /tmp/bitlk.dat
  cp /tmp/bitlk.dat $M/hydra.dat && sync || fail "$1: write"
  umount $M || fail "$1: umount"
  cryptsetup close $MAP || fail "$1: close after writing"
  printf '%s' "$2" | cryptsetup bitlkOpen -r "$dev" $MAP || { fail "$1: open again"; return; }
  mount -t $4 -o ro /dev/mapper/$MAP $M || fail "$1: mount $4 again"
  cmp $M/hydra.dat /tmp/bitlk.dat && echo "  $1: read-write $4${3:+ ($3)}: a 3 MB file written and read back" || fail "$1: the file differs after opening again"
  umount $M; cryptsetup close $MAP
}
if [ "$1" != --ro ]; then
  rw bitlk-togo-aes-xts-128 anaconda "mkfs.vfat -n HYDRA" vfat
  rw bitlk-aes-xts-128 anaconda "mkntfs -Q -F -L HYDRA" ntfs-3g
  rw bitlk-aes-cbc-elephant-256 anaconda "mkfs.vfat -n HYDRA" vfat
fi
[ $fails = 0 ] && echo "BITLK: PASSED ($n images)" || echo "BITLK: FAILED ($fails)"
exit $((fails > 0))
