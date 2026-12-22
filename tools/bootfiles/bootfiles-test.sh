#!/bin/bash
# w24-b: VM test of the boot-file import (src/fs/client.rs read_boot_files, src/fs/bootlist.rs).
# Run in WSL as root after `make build`:   bash tools/bootfiles/bootfiles-test.sh [K]
#
# Boots a copy of dist/x86_64/hydra.img (the build's EFI image: esp/bin and FILES.TXT; as an
# ISO's El Torito image, the way make build's kernel.iso boots) with 5
# more files with long names (260 in \bin), on an overlay of the pool, twice:
#   1. as it is: every file listed, nothing failed;
#   2. with the test switch bootfiles-failat=K (\hydra\options.txt; default K=55, the NUC's
#      count): the listing of \bin fails from entry K on, as on the NUC, and FILES.TXT must
#      still bring in every file (the 5 test files included: "[+] Imported ... zzw24b").
# Prints PASS/FAIL per case. One VM at a time (vmslot); files on WSL's disk, deleted after.
set -u
K=${1:-55}
R=/opt/u2604
TREE=$(cd "$(dirname "$0")/../.." && pwd)
TAG=$(basename "$TREE" | tr -d -c 'a-z0-9')
W=$R/tmp/$TAG/bootfiles; rm -rf $W; mkdir -p $W/add
mountpoint -q $R/proc || mount -t proc proc $R/proc
for m in sys dev dev/pts; do mountpoint -q $R/$m || mount --bind /$m $R/$m; done
mkdir -p $R/tmp/$TAG/tree/tools; cp "$TREE/tools/hydra_run.py" $R/tmp/$TAG/tree/tools/
IMG=$TREE/dist/x86_64/hydra.img
[ -f "$IMG" ] || { echo "no $IMG: run make build"; exit 1; }
cp "$IMG" $W/base.img
mcopy -n -i $W/base.img ::/bin/FILES.TXT $W/FILES.TXT || { echo "FAIL: the image has no \\bin\\FILES.TXT"; exit 1; }
for i in 1 2 3 4 5; do printf 'w24b boot-file test %s\n' $i > "$W/add/zzw24b-a-long-boot-file-name-$i.chk"; done
python3 - "$W" <<'PY'
import os, sys, zlib
w = sys.argv[1]
with open(w + "/FILES.TXT", "ab") as f:
    for n in sorted(os.listdir(w + "/add")):
        b = open(w + "/add/" + n, "rb").read()
        f.write(b"%08x %d %s\n" % (zlib.crc32(b) & 0xFFFFFFFF, len(b), n.encode()))
PY
mcopy -i $W/base.img $W/add/* ::/bin/ && mcopy -o -i $W/base.img $W/FILES.TXT ::/bin/FILES.TXT || { echo "FAIL: cannot add the test files"; exit 1; }
NBIN=$(mdir -b -i $W/base.img ::/bin | grep -vic '/files\.txt\(\.new\)\?$')   # as the kernel counts: FILES.TXT left out
NTXT=$(grep -vc '^#' $W/FILES.TXT)
echo "image: $NBIN files in \\bin (FILES.TXT left out), $NTXT in FILES.TXT"
cp $W/base.img $W/fail.img; mv $W/base.img $W/plain.img
printf 'bootfiles-failat=%s\r\n' "$K" > $W/options.txt
mmd -i $W/fail.img ::/hydra 2>/dev/null; mcopy -o -i $W/fail.img $W/options.txt ::/hydra/options.txt
# Each image as the El Torito image of an ISO, as make build boots it (the firmware reads \bin there)
for c in plain fail; do
  rm -rf $W/iso_root; mkdir -p $W/iso_root; mv $W/$c.img $W/iso_root/efiboot.img
  xorriso -as mkisofs -V HYDRA -e efiboot.img -no-emul-boot -o $W/$c.iso $W/iso_root >/dev/null 2>&1 || { echo "FAIL: xorriso"; exit 1; }
done
rm -rf $W/iso_root

rc=0
for c in plain fail; do
  OV=/root/pool/$TAG-bootfiles.qcow2
  timeout 900 chroot $R /usr/local/bin/vmslot /bin/bash -c "cd /tmp/$TAG/tree && export HYDRA_ISO=/tmp/$TAG/bootfiles/$c.iso && rm -f $OV && qemu-img create -q -f qcow2 -F qcow2 -b /root/pool/hydrapool.qcow2 $OV && timeout 800 python3 tools/hydra_run.py --shared-host --smp 2 --accel kvm --disk $OV --log /tmp/$TAG/bootfiles/$c.log --boot-wait 240 --wait 30 --login '' 'echo BF-DONE' > /tmp/$TAG/bootfiles/$c.harness.txt 2>&1; rm -f $OV"
  rm -f $R$OV
  L=$(tr -d '\000\r' < $W/$c.log)
  S=$(echo "$L" | grep -a '\[boot\] boot files: [0-9]* listed' | tail -1)
  echo "$c: $S"
  echo "$L" | grep -a '\[boot\] boot files: ' | grep -av ' listed, \| unchanged, ' | head -5 | sed "s/^/$c:   /"
  imp=$(echo "$L" | grep -ac "Imported '.bin.zzw24b")
  if [ $c = plain ]; then
    exp="^\[boot\] boot files: $NBIN listed, $NTXT in FILES.TXT \(0 not listed\), [0-9]+ wanted, [0-9]+ read, 0 failed \(listing complete"
  else
    exp="^\[boot\] boot files: [0-9]+ listed, $NTXT in FILES.TXT \([0-9]+ not listed\), [0-9]+ wanted, [0-9]+ read, 0 failed \(LISTING STOPPED"
  fi
  if echo "$S" | grep -qE "$exp" && [ "$imp" = 5 ]; then
    w=$(echo "$S" | sed -E 's/.* ([0-9]+) wanted, ([0-9]+) read.*/\1 \2/'); set -- $w
    if [ "$1" = "$2" ]; then echo "$c: PASS (the 5 long-named test files imported)"; else echo "$c: FAIL (wanted $1, read $2)"; rc=1; fi
  else
    echo "$c: FAIL (summary does not match, or $imp of 5 test files imported)"; rc=1
  fi
  # (the switch counts directory records: . and .. too)
  [ $c = fail ] && { n=$(echo "$S" | sed -E 's/^\[boot\] boot files: ([0-9]+) listed.*/\1/'); [ "${n:-999}" -le "$K" ] || { echo "fail: FAIL ($n listed, expected at most $K)"; rc=1; }; }
done
mkdir -p "$TREE/scratch"; cp $W/*.log "$TREE/scratch/" 2>/dev/null
rm -rf $W
exit $rc
