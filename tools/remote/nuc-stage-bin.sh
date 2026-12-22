#!/bin/bash
# w24-b: stage the boot files (\bin of the EFI partition) on a Hydra machine over SSH, with a
# \bin\FILES.TXT made from the partition's exact \bin afterwards.
#
#   nuc-stage-bin.sh [-k KEY] [-K KNOWN_HOSTS] HOST [SOURCE]
#
# SOURCE: a directory of files, or a FAT image whose ::/bin is taken (default the tree's
# dist/x86_64/hydra.img). Run from the tree (WSL or Linux with mtools, python3, ssh).
# The files, tools/bootfiles/files_txt.py and tools/remote/stage-bin-remote.sh go up as one
# checked tar into ~hydra-lab/stage-bin/run-TIME; the remote half then runs as root detached
# from SSH (setsid nohup, log stage.log there; an SSH drop cannot stop it halfway) and this
# script follows its log. See stage-bin-remote.sh for the steps (lock, mount and space checks,
# backup with the restore command, copy, FILES.TXT written atomically and read back). The
# kernel opens each FILES.TXT name directly, so a firmware whose directory listing breaks off
# still imports every file: anything that writes \bin must write FILES.TXT afterwards
# (docs/boot-files.md). Ends with STAGE-BIN-OK (exit 0) or STAGE-BIN-FAIL.
set -u
KOPT=()
while getopts "k:K:" o; do case $o in k|K) KOPT+=(-$o "$OPTARG") ;; *) exit 2 ;; esac; done
shift $((OPTIND - 1))
[ $# -ge 1 ] || { sed -n '5,16p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
HOST=$1; SRC=${2:-dist/x86_64/hydra.img}
TREE=$(cd "$(dirname "$0")/../.." && pwd)
R=("$TREE/tools/remote/nuc-run.sh" "${KOPT[@]}" "$HOST")
L=$(mktemp -d); trap 'rm -rf "$L"' EXIT; mkdir "$L/new" "$L/new/bin"
if [ -d "$SRC" ]; then
    cp -- "$SRC"/* "$L/new/bin/" 2>/dev/null
elif [ -f "$SRC" ]; then
    mcopy -s -n -i "$SRC" '::/bin/*' "$L/new/bin/" || { echo "EXTRACT-FAIL: no ::/bin in $SRC"; exit 1; }
else
    echo "no such SOURCE: $SRC"; exit 1
fi
rm -f "$L"/new/bin/[Ff][Ii][Ll][Ee][Ss].[Tt][Xx][Tt] "$L"/new/bin/[Ff][Ii][Ll][Ee][Ss].[Tt][Xx][Tt].[Nn][Ee][Ww]
N=$(ls "$L/new/bin" | wc -l)
[ "$N" -gt 0 ] || { echo "SOURCE $SRC has no files: nothing staged"; exit 1; }
echo "files to stage: $N"
cp "$TREE/tools/bootfiles/files_txt.py" "$L/new/"
cp "$TREE/tools/remote/stage-bin-remote.sh" "$L/"
tar -C "$L" -cf "$L/stage.tar" new stage-bin-remote.sh; SUM=$(sha256sum "$L/stage.tar" | cut -d' ' -f1)
RUN=run-$(date +%Y%m%d-%H%M%S)
"${R[@]}" "mkdir -p ~/stage-bin/$RUN && cat > ~/stage-bin/$RUN/stage.tar" < "$L/stage.tar" || { echo "UPLOAD-FAIL"; exit 1; }
st=$("${R[@]}" "cd ~/stage-bin/$RUN && if [ \$(sha256sum stage.tar | cut -d' ' -f1) != $SUM ]; then echo TAR-MISMATCH; exit 1; fi && tar -xf stage.tar && echo TAR-OK && (sudo setsid nohup bash ./stage-bin-remote.sh > stage.log 2>&1 < /dev/null &) && echo STARTED")
echo "$st"
echo "$st" | grep -qx STARTED || { echo "STAGE-BIN-FAIL: not started"; exit 1; }
# Follow the log until its last line (SSH drops are retried; the remote run goes on)
seen=0
for i in $(seq 1 600); do
    out=$("${R[@]}" "cat ~/stage-bin/$RUN/stage.log 2>/dev/null" 2>/dev/null) || { sleep 5; continue; }
    n=$(printf '%s\n' "$out" | grep -c .)
    [ "$n" -gt "$seen" ] && { printf '%s\n' "$out" | grep . | tail -n +$((seen + 1)); seen=$n; }
    printf '%s\n' "$out" | grep -qx 'STAGE-BIN-OK' && exit 0
    printf '%s\n' "$out" | grep -qx 'STAGE-BIN-FAIL' && exit 1
    sleep 2
done
echo "STAGE-BIN-FAIL: no end after 20 minutes; the log: ~hydra-lab/stage-bin/$RUN/stage.log"; exit 1
