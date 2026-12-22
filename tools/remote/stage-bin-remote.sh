#!/bin/bash
# w24-b: the on-machine half of tools/remote/nuc-stage-bin.sh. Runs as root on the Hydra
# machine, detached from SSH (setsid nohup), from a directory holding new/bin/* and
# new/files_txt.py; its log is stage.log next to it. Last line: STAGE-BIN-OK or STAGE-BIN-FAIL.
#
#   stage-bin-remote.sh            the EFI partition of /run/hydra/boot-disk
#   STAGE_IMG=FILE stage-bin-remote.sh   a FAT image instead (tests; no mount check)
#
# Steps: one run at a time (flock); the partition must not be mounted; \bin is backed up into
# bin-YYYYmmdd-HHMMSS (through .part, the file count checked against the partition's); the
# files must fit (free space + the files they replace + 1 MiB); the files are copied one by
# one; then the whole \bin is read back, FILES.TXT is written from it as FILES.TXT.new, renamed
# over FILES.TXT, read back and compared, and every staged file is compared (FAT names without
# case). Any failure after the first write rewrites FILES.TXT from what the partition then holds
# (so the kernel's list matches the files) and prints the restore command.
set -u
W=$(cd "$(dirname "$0")" && pwd); cd "$W"
WROTE=0; DONE=0; B=""; I=""
say() { echo "$(date +%H:%M:%S) $*"; }
fail() { say "FAILED: $*"; exit 1; }
files_txt_from_esp() {
    # FILES.TXT from the partition's \bin as it is now
    local A; A=$(mktemp -d) || return 1
    mcopy -n -i "$I" '::/bin/*' "$A/" 2>/dev/null || { rm -rf "$A"; return 1; }
    rm -f "$A"/[Ff][Ii][Ll][Ee][Ss].[Tt][Xx][Tt] "$A"/[Ff][Ii][Ll][Ee][Ss].[Tt][Xx][Tt].[Nn][Ee][Ww]
    python3 new/files_txt.py "$A" "$W/FILES.TXT.out" > /dev/null || { rm -rf "$A"; return 1; }
    mcopy -o -i "$I" "$W/FILES.TXT.out" ::/bin/FILES.TXT.new || { rm -rf "$A"; return 1; }
    mren -o -i "$I" ::/bin/FILES.TXT.new ::/bin/FILES.TXT 2>/dev/null \
        || { mdel -i "$I" ::/bin/FILES.TXT 2>/dev/null; mren -i "$I" ::/bin/FILES.TXT.new ::/bin/FILES.TXT; } \
        || { rm -rf "$A"; return 1; }
    mcopy -n -i "$I" ::/bin/FILES.TXT "$W/FILES.TXT.back" && cmp -s "$W/FILES.TXT.out" "$W/FILES.TXT.back" || { rm -rf "$A"; return 1; }
    rm -rf "$W/readback"; mv "$A" "$W/readback"
}
finish() {
    local rc=$?
    if [ $DONE = 0 ]; then
        if [ $WROTE = 1 ]; then
            say "the copy did not finish: FILES.TXT is rewritten from what \\bin holds now"
            files_txt_from_esp && say "FILES.TXT rewritten" || say "FILES.TXT could NOT be rewritten"
        fi
        [ -n "$B" ] && [ -d "$W/$B" ] && say "backup: $W/$B; restore: mcopy -o -i $I $W/$B/* ::/bin/  (then run this script again, or rewrite FILES.TXT)"
        sync
        echo STAGE-BIN-FAIL
    else
        sync
    fi
    exit $rc
}
trap finish EXIT
trap 'fail "stopped by a signal"' HUP INT TERM

exec 9> /run/lock/hydra-stage-bin.lock 2>/dev/null || exec 9> "$W/.lock"
flock -n 9 || fail "another stage run holds the lock"

if [ -n "${STAGE_IMG:-}" ]; then
    I=$STAGE_IMG
    [ -f "$I" ] || fail "no image $I"
else
    d=$(cat /run/hydra/boot-disk 2>/dev/null)
    [ -n "$d" ] || fail "no boot disk in /run/hydra/boot-disk"
    read -r s node < <(sfdisk -J "/dev/$d" | python3 -c 'import json,sys;t=json.load(sys.stdin)["partitiontable"];p=[p for p in t["partitions"] if p["type"].upper()=="C12A7328-F81F-11D2-BA4B-00A0C93EC93B"][0];print(p["start"]*t.get("sectorsize",512), p["node"])' 2>/dev/null)
    [ -n "${s:-}" ] && [ -n "${node:-}" ] || fail "no EFI partition on /dev/$d"
    grep -q "^$node " /proc/mounts && fail "$node is mounted: unmount it first"
    I=/dev/$d@@$s
fi
n_new=$(ls new/bin | wc -l)
[ "$n_new" -gt 0 ] || fail "nothing to stage"
mdir -b -i "$I" ::/bin > "$W/esp-before.txt" || fail "cannot list \\bin"
say "partition $I: $(wc -l < "$W/esp-before.txt") entries in \\bin; $n_new files to stage"

# Backup (per run, through .part, count checked)
B=bin-$(date +%Y%m%d-%H%M%S)
rm -rf "$W/$B.part"; mkdir "$W/$B.part"
mcopy -s -n -i "$I" '::/bin/*' "$W/$B.part/" || { rm -rf "$W/$B.part"; B=""; fail "backup failed"; }
nb=$(ls -A "$W/$B.part" | wc -l); ne=$(wc -l < "$W/esp-before.txt")
[ "$nb" = "$ne" ] || { rm -rf "$W/$B.part"; B=""; fail "backup has $nb files, \\bin $ne"; }
mv "$W/$B.part" "$W/$B"
say "backup: $W/$B ($nb files); restore: mcopy -o -i $I $W/$B/* ::/bin/"

# Space: the new files, less those they replace (sizes from the backup), plus 1 MiB
free=$(mdir -i "$I" ::/ | sed -n 's/^ *\([0-9 ]*\) bytes free.*/\1/p' | tr -d ' ')
[ -n "$free" ] || fail "cannot read the free space"
need=1048576
for f in new/bin/*; do
    n=$(basename "$f"); sz=$(stat -c %s "$f")
    g=$(ls -A "$W/$B" | grep -ixF -- "$n" | head -1)
    old=0; [ -n "$g" ] && old=$(stat -c %s "$W/$B/$g")
    need=$((need + sz - old))
done
say "space: $free bytes free, $need needed"
[ "$need" -le "$free" ] || fail "not enough space on the partition ($need needed, $free free): nothing written"

# The copy, file by file
WROTE=1
for f in new/bin/*; do
    mcopy -o -i "$I" "$f" ::/bin/ || fail "copy of $(basename "$f") failed"
done
say "copied $n_new files"

files_txt_from_esp || fail "FILES.TXT could not be written and read back"
bad=0
for f in new/bin/*; do
    n=$(basename "$f")
    g=$(ls "$W/readback" | grep -ixF -- "$n" | head -1)
    if [ -z "$g" ] || ! cmp -s -- "$f" "$W/readback/$g"; then say "DIFF $n"; bad=1; fi
done
[ $bad = 0 ] || fail "staged files differ on the partition"
say "\\bin: $(ls "$W/readback" | wc -l) files, FILES.TXT: $(grep -vc '^#' "$W/FILES.TXT.out") entries"
rm -rf "$W/readback"
DONE=1
echo STAGE-BIN-OK
