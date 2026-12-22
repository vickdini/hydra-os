#!/bin/bash
# w24-b: after a boot, did the kernel import every boot file? Runs ON the Hydra machine as root
# (over SSH: tools/remote/nuc-run.sh ... 'sudo bash -s' < tools/remote/nuc-bootfiles-check.sh).
#
# Compares the EFI partition's \bin (files, FILES.TXT entries, the files the kernel wants:
# *.elf *.so *.so.* *.chk) with this boot's lines "[boot] boot files: N listed, M in
# FILES.TXT ..." (dmesg, else the newest \logs\bootNNN.txt), and checks that the programs
# installed from /bin exist (/usr/libexec/hydra-nm). Prints BOOTFILES-OK or BOOTFILES-BAD.
set -u
d=$(cat /run/hydra/boot-disk 2>/dev/null) || { echo "no /run/hydra/boot-disk"; exit 1; }
s=$(sfdisk -J /dev/$d | python3 -c 'import json,sys;t=json.load(sys.stdin)["partitiontable"];print([p["start"]*t.get("sectorsize",512) for p in t["partitions"] if p["type"].upper()=="C12A7328-F81F-11D2-BA4B-00A0C93EC93B"][0])')
I=/dev/$d@@$s
T=$(mktemp -d); trap 'rm -rf $T' EXIT
mdir -b -i $I ::/bin > $T/bin.txt || { echo "cannot list the EFI partition's \\bin"; exit 1; }
sed 's|.*/||' $T/bin.txt > $T/names.txt
NBIN=$(grep -vic '^files\.txt\(\.new\)\?$' $T/names.txt)   # as the kernel counts: FILES.TXT left out
NWANT=$(grep -iE '\.(elf|so|chk)$|\.so\.' $T/names.txt | wc -l)
NTXT=0; mcopy -n -i $I ::/bin/FILES.TXT $T/FILES.TXT 2>/dev/null && NTXT=$(tr -d '\r' < $T/FILES.TXT | grep -vc '^#')
echo "EFI partition: $NBIN files in \\bin ($NWANT the kernel imports), FILES.TXT: $NTXT entries"
L=$(dmesg 2>/dev/null | grep -a '\[boot\] boot files: ')
if [ -z "$L" ]; then
  # The newest boot log: the highest start number on a first line
  best=""; bn=-1
  for f in $(mdir -b -i $I ::/logs 2>/dev/null | grep -i '/boot[0-9]*\.txt$'); do
    mcopy -n -i $I "::${f#::}" $T/log.txt 2>/dev/null || continue
    n=$(head -1 $T/log.txt | tr -d '\r' | grep -o '[0-9][0-9]*' | head -1)
    [ -n "$n" ] && [ "$n" -gt "$bn" ] && { bn=$n; best=$f; cp $T/log.txt $T/best.txt; }
  done
  [ -n "$best" ] && { echo "(from $best, start $bn)"; L=$(tr -d '\r\000' < $T/best.txt | grep -a '\[boot\] boot files: '); }
fi
echo "$L" | sed 's/^/  /'
S=$(echo "$L" | grep -a ' listed, ' | tail -1)
ok=1
[ -n "$S" ] || { echo "no summary line (an old kernel?)"; ok=0; }
if [ -n "$S" ]; then
  listed=$(echo "$S" | sed -E 's/.*boot files: ([0-9]+) listed.*/\1/')
  wanted=$(echo "$S" | sed -E 's/.* ([0-9]+) wanted.*/\1/')
  read=$(echo "$S" | sed -E 's/.* ([0-9]+) read.*/\1/')
  failed=$(echo "$S" | sed -E 's/.* ([0-9]+) failed.*/\1/')
  echo "kernel: $listed listed, $wanted wanted, $read read, $failed failed; ESP: $NBIN files, $NWANT wanted"
  [ "$listed" = "$NBIN" ] || echo "NOTE: the firmware's listing saw $listed of $NBIN files (FILES.TXT must fill the gap)"
  [ "$read" -ge "$NWANT" ] || { echo "BAD: read $read < $NWANT files the kernel should import"; ok=0; }
  [ "$failed" = 0 ] || { echo "BAD: $failed files failed (see the lines above)"; ok=0; }
fi
for p in /usr/libexec/hydra-nm; do [ -x $p ] && echo "present: $p" || { echo "BAD: missing $p"; ok=0; }; done
[ $ok = 1 ] && echo BOOTFILES-OK || echo BOOTFILES-BAD
