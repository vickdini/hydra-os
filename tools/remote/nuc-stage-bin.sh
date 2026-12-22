#!/bin/bash
# w24-b: stage the boot files (\bin of the EFI partition) on a Hydra machine over SSH, with a
# \bin\FILES.TXT made from the partition's exact \bin afterwards.
#
#   nuc-stage-bin.sh [-k KEY] [-K KNOWN_HOSTS] HOST [SOURCE]
#
# SOURCE: a directory of files, or a FAT image whose ::/bin is taken (default the tree's
# dist/x86_64/hydra.img). Run from the tree (WSL or Linux with mtools, python3, ssh).
# On the machine (as root, through sudo): the partition's \bin is backed up once per day
# into ~hydra-lab/stage-bin/bin-YYYYMMDD, the files are copied over (mcopy -o), then the
# whole \bin is read back, FILES.TXT is written from it (tools/bootfiles/files_txt.py,
# shipped along) and copied in, and every staged file is compared. The kernel opens each
# FILES.TXT name directly, so a firmware whose directory listing breaks off still imports
# all of them: anything that writes \bin must write FILES.TXT afterwards (docs/boot-files.md).
# Prints STAGE-BIN-OK at the end.
set -u
KOPT=()
while getopts "k:K:" o; do case $o in k|K) KOPT+=(-$o "$OPTARG") ;; *) exit 2 ;; esac; done
shift $((OPTIND - 1))
[ $# -ge 1 ] || { sed -n '5,16p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
HOST=$1; SRC=${2:-dist/x86_64/hydra.img}
TREE=$(cd "$(dirname "$0")/../.." && pwd)
R=("$TREE/tools/remote/nuc-run.sh" "${KOPT[@]}" "$HOST")
L=$(mktemp -d); trap 'rm -rf $L' EXIT; mkdir $L/bin
if [ -d "$SRC" ]; then cp "$SRC"/* $L/bin/; else mcopy -s -n -i "$SRC" ::/bin/* $L/bin/ || { echo EXTRACT-FAIL; exit 1; }; fi
rm -f $L/bin/FILES.TXT $L/bin/FILES.TXT.new
echo "files to stage: $(ls $L/bin | wc -l)"
cp "$TREE/tools/bootfiles/files_txt.py" $L/
tar -C $L -cf $L/stage.tar bin files_txt.py; SUM=$(sha256sum $L/stage.tar | cut -d' ' -f1)
"${R[@]}" 'mkdir -p ~/stage-bin && cat > ~/stage-bin/stage.tar' < $L/stage.tar || { echo UPLOAD-FAIL; exit 1; }
"${R[@]}" "cd ~/stage-bin && [ \$(sha256sum stage.tar | cut -d' ' -f1) = $SUM ] && echo TAR-OK && rm -rf new && mkdir new && tar -C new -xf stage.tar && sudo bash -s" <<'REM'
set -u
d=$(cat /run/hydra/boot-disk); s=$(sfdisk -J /dev/$d | python3 -c 'import json,sys;t=json.load(sys.stdin)["partitiontable"];print([p["start"]*t.get("sectorsize",512) for p in t["partitions"] if p["type"].upper()=="C12A7328-F81F-11D2-BA4B-00A0C93EC93B"][0])')
I=/dev/$d@@$s; cd ~hydra-lab/stage-bin
B=bin-$(date +%Y%m%d)
if [ ! -d $B ]; then mkdir $B && mcopy -s -n -i $I ::/bin/* $B/ || { echo BACKUP-FAIL; exit 1; }; fi
echo "backup ($B): $(ls $B | wc -l) files"
mcopy -o -i $I new/bin/* ::/bin/ || { echo COPY-FAIL; exit 1; }
# FILES.TXT from the partition's whole \bin as it is now (files staged earlier included)
A=$(mktemp -d); mcopy -n -i $I ::/bin/* $A/ || { echo READBACK-FAIL; exit 1; }
rm -f $A/FILES.TXT $A/FILES.TXT.new
python3 new/files_txt.py $A $A/FILES.TXT.out >/dev/null || { echo FILES-TXT-FAIL; exit 1; }
mcopy -o -i $I $A/FILES.TXT.out ::/bin/FILES.TXT || { echo FILES-TXT-COPY-FAIL; exit 1; }
mdel -i $I ::/bin/FILES.TXT.new 2>/dev/null
bad=0
for f in new/bin/*; do cmp -s $f $A/$(basename $f) || { echo "DIFF $f"; bad=1; }; done
echo "ESP \\bin: $(ls $A | grep -vc '^FILES.TXT') files, FILES.TXT: $(grep -vc '^#' $A/FILES.TXT.out) entries"
rm -rf $A; sync
[ $bad = 0 ] && echo STAGE-BIN-OK
REM
