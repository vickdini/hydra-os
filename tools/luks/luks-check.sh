#!/bin/bash
# w31-s: LUKS, dm-crypt speed and TRIM in a Hydra VM: the guest side of luks-test.sh (root in
# the Ubuntu chroot, esp/bin/lukschk.chk). `luks-check.sh all` runs every part; the parts:
#   luks    - LUKS2 (Argon2id, PBKDF2) and LUKS1 (PBKDF2; XTS and CBC-ESSIV) on the test disk's
#             partitions 1-4: luksFormat, open (LUKS2: the volume key goes through the kernel
#             keyring, the table says :64:logon:cryptsetup:...), no key left in /proc/keys,
#             a FAT file system written and read back after closing and opening again, a wrong
#             passphrase refused; then udisksctl unlock/mount/unmount/lock of the LUKS2 volume.
#   speed   - MB/s read and written through dm-crypt (aes-xts-plain64 512-bit, aes-cbc-essiv,
#             aes-cbc-elephant as BitLocker's old mode) on partition 6, and the disk without it.
#   trim    - discards: the disks' discard limits, blkdiscard on the disk, through dm-crypt with
#             and without allow_discards (EOPNOTSUPP), and on the USB stick (UNMAP); a discarded
#             range reads back as zeros (QEMU punches holes in the image: discard=unmap).
# Every result line starts with LUKSCHK; the last is "LUKSCHK: PASSED" or "LUKSCHK: FAILED (n)".
# The test disk is the 640 MiB disk, the stick the USB disk (luks-test.sh makes both).
fails=0
say() { echo "LUKSCHK $*"; }
fail() { say "FAIL: $*"; fails=$((fails + 1)); }
PW=hydra-luks-pass
D=$(lsblk -dnbpo NAME,SIZE,TRAN | awk '$2 == 671088640 && $3 != "usb" {print $1}' | head -1)
S=$(lsblk -dnpo NAME,TRAN | awk '$2 == "usb" {print $1}' | head -1)
[ -n "$D" ] || { fail "no 640 MiB test disk"; say "FAILED (1)"; exit 1; }
say "test disk $D, stick ${S:-none}; $(cryptsetup --version)"
printf %s "$PW" > /tmp/luks.pw
head -c 64 /dev/urandom > /tmp/luks.key # plain mode reads the whole key from the file
M=/tmp/luks-mnt; mkdir -p $M

# a keyring key of cryptsetup's left anywhere (/proc/keys lists the caller's keys)
keys_left() { grep -c 'cryptsetup:' /proc/keys; }

luks_one() { # luks_one PART NAME luksFormat-options...
  local p=$1 n=$2; shift 2
  local t0=$(date +%s.%N)
  cryptsetup luksFormat -q --key-file /tmp/luks.pw "$@" $p >/tmp/luks.err 2>&1 || { fail "$n: luksFormat: $(tail -2 /tmp/luks.err)"; return; }
  local t1=$(date +%s.%N)
  local kdf=$(cryptsetup luksDump $p | sed -n 's/^\s*PBKDF:\s*//p;s/^\s*Hash spec:\s*/pbkdf2 /p' | head -1)
  local mem=$(cryptsetup luksDump $p | sed -n 's/^\s*Memory:\s*//p' | head -1)
  cryptsetup open --key-file /tmp/luks.pw $p lk-$n >/tmp/luks.err 2>&1 || { fail "$n: open: $(tail -3 /tmp/luks.err)"; return; }
  local t2=$(date +%s.%N)
  local key=$(dmsetup table lk-$n | awk '{print $5}')
  local ver=$(cryptsetup luksDump $p | sed -n 's/^Version:\s*//p')
  if [ "$ver" = 2 ]; then
    case "$key" in :*:logon:cryptsetup:*) ;; *) fail "$n: the LUKS2 table's key is '$key', not a keyring key";; esac
  fi
  [ "$(keys_left)" = 0 ] || fail "$n: a cryptsetup key is left in the keyring: $(grep cryptsetup: /proc/keys)"
  local ss=$(blockdev --getss /dev/mapper/lk-$n)
  # FAT (fusefatfs: 512-byte sectors only) or, on 4096-byte sectors (cryptsetup's LUKS2
  # default here), NTFS (ntfs-3g)
  local fs=vfat mk="mkfs.vfat -n LUKS$ver"
  [ "$ss" = 512 ] || { fs=ntfs-3g; mk="mkntfs -Q -F -L LUKS$ver"; }
  { $mk /dev/mapper/lk-$n && mount -t $fs /dev/mapper/lk-$n $M; } >/tmp/luks.err 2>&1 || { fail "$n: mkfs/mount $fs ($ss-byte sectors): $(tail -3 /tmp/luks.err | tr '\n' ' ')"; cryptsetup close lk-$n; return; }
  head -c 2000000 /dev/urandom > /tmp/luks.dat
  cp /tmp/luks.dat $M/f.dat && cp /tmp/luks.dat /tmp/luks-$n.dat && sync && umount $M || fail "$n: write"
  cryptsetup close lk-$n || fail "$n: close"
  [ -e /dev/mapper/lk-$n ] && fail "$n: still mapped after close"
  cryptsetup open --key-file /tmp/luks.pw -r $p lk-$n && mount -t $fs -o ro /dev/mapper/lk-$n $M && cmp -s $M/f.dat /tmp/luks.dat || fail "$n: the file differs after opening again"
  umount $M 2>/dev/null; cryptsetup close lk-$n 2>/dev/null
  printf wrong | cryptsetup open --key-file - $p lk-$n >/tmp/luks.err 2>&1 && { fail "$n: a wrong passphrase opened it"; cryptsetup close lk-$n; }
  say "$n: LUKS$ver, $(cryptsetup luksDump $p | sed -n 's/^\s*Cipher:\s*//p;s/^Cipher name:\s*//p' | head -1), KDF ${kdf:-?}${mem:+ memory $mem}; format $(awk "BEGIN{printf \"%.2f\", $t1 - $t0}") s, open $(awk "BEGIN{printf \"%.2f\", $t2 - $t1}") s; $ss-byte sectors, $fs; table key ${key:0:22}; file OK"
}

part_luks() {
  luks_one ${D}1 l2argon --type luks2 --pbkdf argon2id --iter-time 1000
  luks_one ${D}2 l2pbkdf2 --type luks2 --pbkdf pbkdf2 --iter-time 500 --sector-size 512
  luks_one ${D}3 l1xts --type luks1 --iter-time 500
  luks_one ${D}4 l1cbc --type luks1 --cipher aes-cbc-essiv:sha256 --key-size 256 --iter-time 500
  # udisks2 (what Dolphin calls): unlock, mount, unmount, lock
  local u
  if ! udisksctl status >/dev/null 2>&1; then
    # the Hydra shell has no desktop: start the system bus and udisksd as the desktop does
    dbus-send --system --dest=org.freedesktop.DBus --print-reply / org.freedesktop.DBus.GetId >/dev/null 2>&1 || { mkdir -p /run/dbus; rm -f /run/dbus/system_bus_socket /run/dbus/pid; dbus-daemon --system --fork; }
    (setsid /usr/libexec/udisks2/udisksd --no-debug >/tmp/udisksd.log 2>&1 &)
    for i in $(seq 1 30); do udisksctl status >/dev/null 2>&1 && break; sleep 1; done
  fi
  u=$(udisksctl unlock -b ${D}1 --key-file /tmp/luks.pw 2>&1) || { fail "udisksctl unlock: $u"; return; }
  local dm=$(echo "$u" | sed -n 's/.* as \(\/dev\/dm-[0-9]*\).*/\1/p')
  [ -n "$dm" ] || { fail "udisksctl unlock said: $u"; return; }
  local key=$(dmsetup table "$(cat /sys/block/$(basename $dm)/dm/name)" | awk '{print $5}')
  local m=$(udisksctl mount -b $dm 2>&1) || fail "udisksctl mount: $m"
  local mp=$(udisksctl info -b $dm | sed -n 's/^ *MountPoints: *//p')
  [ -n "$mp" ] && cmp -s "$mp/f.dat" /tmp/luks-l2argon.dat || fail "udisks mount: no file at '$mp': $(ls -la "$mp" 2>&1 | tr '\n' ' '); $(grep " $mp " /proc/mounts)"
  udisksctl unmount -b $dm >/dev/null || fail "udisksctl unmount"
  udisksctl lock -b ${D}1 >/dev/null || fail "udisksctl lock"
  [ -e $dm ] && fail "udisksctl lock: $dm still there"
  # cryptsetup 2.8 leaves the volume key in the activating thread's keyring (udisksd's worker
  # lives on); w31-s drops it when the device is removed (and a thread keyring when its thread ends)
  local i; for i in $(seq 0 40); do [ "$(keys_left)" = 0 ] && break; sleep 1; done
  [ "$(keys_left)" = 0 ] || fail "udisks: a cryptsetup key is left after 40 s: $(cat /proc/keys | tr '\n' ';')"
  say "udisks: keys left after the lock: none after $i s"
  say "udisks: $u; key ${key:0:22}; mounted at $mp; file OK; locked"
}

# MB/s of dd ($1 = if, $2 = of, $3 = MiB)
mbs() { dd if=$1 of=$2 bs=1M count=$3 ${4:+$4} 2>&1 | sed -n 's/.*, \([0-9.,]* [MGk]B\/s\)$/\1/p'; }

part_speed() {
  local p=${D}6 n=$(( $(blockdev --getsz ${D}6) ))
  local raw_r=$(mbs $p /dev/null 120 iflag=direct)
  local raw_w=$(mbs /dev/zero $p 120 "oflag=direct conv=fsync")
  say "speed: the partition itself: read $raw_r, write $raw_w"
  local k64=$(head -c 64 /dev/urandom | od -An -tx1 | tr -d ' \n')
  local k32=${k64:0:64}
  for c in "aes-xts-plain64 $k64 4096" "aes-xts-plain64 $k64 512" "aes-cbc-essiv:sha256 $k32 512" "aes-cbc-elephant $k64 512"; do
    set -- $c
    local opt=""; [ "$3" != 512 ] && opt=" 1 sector_size:$3"
    dmsetup create lk-speed --table "0 $n crypt $1 $2 0 $p 0$opt" || { fail "speed: dmsetup $1"; continue; }
    local w=$(mbs /dev/zero /dev/mapper/lk-speed 120 "oflag=direct conv=fsync")
    local r=$(mbs /dev/mapper/lk-speed /dev/null 120 iflag=direct)
    dmsetup remove lk-speed
    # the same over a zero target: no disk, the cipher alone (reads decrypt zeros, writes vanish)
    dmsetup create lk-zero --table "0 $n zero" && dmsetup create lk-speed --table "0 $n crypt $1 $2 0 /dev/mapper/lk-zero 0$opt" || { fail "speed: zero $1"; dmsetup remove lk-zero; continue; }
    local zw=$(mbs /dev/zero /dev/mapper/lk-speed 120 "oflag=direct conv=fsync")
    local zr=$(mbs /dev/mapper/lk-speed /dev/null 120 iflag=direct)
    dmsetup remove lk-speed; dmsetup remove lk-zero
    say "speed: $1 ($((${#2} * 4))-bit key, $3-byte sectors): disk read $r, write $w; cipher only read $zr, write $zw"
  done
}

zeros_at() { # zeros_at DEV OFFSET_MIB MIB: whether the range reads back as zeros
  [ "$(dd if=$1 bs=1M skip=$2 count=$3 iflag=direct 2>/dev/null | tr -d '\000' | wc -c)" = 0 ]
}
fill_at() { # fill_at DEV OFFSET_MIB MIB: 0xff bytes written
  head -c $(($3 * 1048576)) /dev/zero | tr '\000' '\377' | dd of=$1 bs=1M seek=$2 oflag=direct conv=fsync 2>/dev/null
}

part_trim() {
  local b=$(basename $D)
  say "trim: $b discard_granularity $(cat /sys/block/$b/queue/discard_granularity) discard_max_bytes $(cat /sys/block/$b/queue/discard_max_bytes)"
  say "trim: lsblk -D: $(lsblk -Dno NAME,DISC-GRAN,DISC-MAX $D | head -1 | tr -s ' ')"
  [ "$(cat /sys/block/$b/queue/discard_max_bytes)" -gt 0 ] || fail "trim: the test disk reports no discards"
  # the disk itself (partition 5)
  fill_at ${D}5 0 16; zeros_at ${D}5 0 16 && fail "trim: the pattern did not land"
  blkdiscard -o 4194304 -l 8388608 ${D}5 || fail "trim: blkdiscard on ${D}5"
  zeros_at ${D}5 4 8 && ! zeros_at ${D}5 0 4 && ! zeros_at ${D}5 12 4 && say "trim: ${D}5: blkdiscard of 8 MiB: that range reads zeros, the rest is kept" || fail "trim: ${D}5 after blkdiscard"
  # dm-crypt without allow_discards: refused, as Linux (and discard_max_bytes 0)
  local p=${D}6
  cryptsetup open --type plain --cipher aes-xts-plain64 --key-size 512 --key-file /tmp/luks.key -q $p lk-trim || fail "trim: plain open"
  local dm=$(basename $(readlink -f /dev/mapper/lk-trim))
  local e; e=$(blkdiscard /dev/mapper/lk-trim 2>&1) && fail "trim: blkdiscard through dm-crypt without allow_discards worked"
  say "trim: without allow_discards: $dm discard_max_bytes $(cat /sys/block/$dm/queue/discard_max_bytes); blkdiscard: ${e:-ok}"
  cryptsetup close lk-trim
  # with allow_discards: passed down to the disk (the partition's range reads zeros)
  fill_at $p 0 16
  cryptsetup open --type plain --cipher aes-xts-plain64 --key-size 512 --key-file /tmp/luks.key --allow-discards -q $p lk-trim || fail "trim: plain open --allow-discards"
  dm=$(basename $(readlink -f /dev/mapper/lk-trim))
  local flags=$(cryptsetup status lk-trim | sed -n 's/^ *flags: *//p')
  blkdiscard -o 0 -l 8388608 /dev/mapper/lk-trim || fail "trim: blkdiscard through dm-crypt with allow_discards"
  cryptsetup close lk-trim
  zeros_at $p 0 8 && ! zeros_at $p 8 4 && say "trim: with allow_discards ($flags; $dm discard_max_bytes was nonzero): 8 MiB discarded through dm-crypt reach the disk" || fail "trim: the discard through dm-crypt did not reach the disk"
  # the USB stick (UNMAP)
  if [ -n "$S" ]; then
    local sb=$(basename $S)
    say "trim: stick $sb discard_max_bytes $(cat /sys/block/$sb/queue/discard_max_bytes)"
    fill_at $S 0 8
    if blkdiscard -o 0 -l 4194304 $S; then
      zeros_at $S 0 4 && ! zeros_at $S 4 4 && say "trim: stick: blkdiscard (UNMAP) of 4 MiB reads zeros, the rest kept" || fail "trim: stick after blkdiscard"
    else
      fail "trim: blkdiscard on the stick"
    fi
  fi
}

case "$1" in
  luks) part_luks;;
  speed) part_speed;;
  trim) part_trim;;
  all|"") part_luks; part_speed; part_trim;;
esac
say "kernel keyring: $(wc -l < /proc/keys) keys visible to root; $(keys_left) of cryptsetup"
rm -f /tmp/luks.pw /tmp/luks.key /tmp/luks.dat /tmp/luks-*.dat
[ $fails = 0 ] && say "PASSED" || say "FAILED ($fails)"
