#!/bin/bash
# nuc-w24o.sh HOST [SECS] [MODE] (wave 24, group 24-O): the open/unlink object-number reuse test on
# the NUC over SSH (tools/remote/nuc-run.sh as hydra-lab; key options as nuc-run.sh's:
# HYDRA_LAB_KEY, HYDRA_LAB_KNOWN_HOSTS). Run from the tree in WSL as root, after the image with
# 24-O is installed there. Copies esp/bin/reusestorm.elf (built from tests/linux/reusestorm_test.c)
# to ~/w24o on the NUC and runs it in ~/w24o/rsd (the pool) for SECS seconds per mode (default 10;
# MODE default all: rd creat path mmap openat2 exec fifo). Last line: REUSESTORM ok or REUSESTORM FAILED.
# No person at the screen is needed; the files it makes are removed afterwards.
set -u
TREE=$(cd "$(dirname "$0")/../.." && pwd)
H=${1:?usage: nuc-w24o.sh HOST [SECS] [MODE]}
S=${2:-10}; M=${3:-all}
[[ $S =~ ^[0-9]+$ ]] || { echo "$S: seconds"; exit 2; }
[[ $M =~ ^(all|rd|creat|path|mmap|openat2|exec|fifo)$ ]] || { echo "$M: a mode"; exit 2; }
RUN="$TREE/tools/remote/nuc-run.sh"
ELF="$TREE/esp/bin/reusestorm.elf"
[ -f "$ELF" ] || { echo "$ELF missing: gcc -O1 -w -pthread -o esp/bin/reusestorm.elf tests/linux/reusestorm_test.c"; exit 1; }
SUM=$(sha256sum "$ELF" | cut -d' ' -f1)
$RUN "$H" "mkdir -p ~/w24o && cat > ~/w24o/reusestorm && chmod 755 ~/w24o/reusestorm && sha256sum ~/w24o/reusestorm" < "$ELF" | grep -q "^$SUM " || { echo "COPY FAILED"; exit 1; }
echo "copied reusestorm"
$RUN "$H" "cd ~/w24o && rm -rf rsd && timeout $((S * 6 + 120)) ./reusestorm \$HOME/w24o/rsd $S $M 2>&1 | grep -E '^(REUSESTORM|FAIL|  detail|note)' | head -40; echo \"rc=\${PIPESTATUS[0]}\"; rm -rf rsd"
