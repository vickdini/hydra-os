#!/bin/bash
# nuc-eye-diag.sh HOST [kdialog|kded] [SECONDS]: runs eye-diag.sh on a Hydra machine over SSH
# (tools/remote/nuc-run.sh, as hydra-lab with sudo) and fetches the result into
# scratch/eye-diag-HOST/ (w22-e, tools/inputdiag). A person at the machine's screen does the
# steps eye-diag.sh prints. Key options as nuc-run.sh's: HYDRA_LAB_KEY, HYDRA_LAB_KNOWN_HOSTS.
TREE=$(cd "$(dirname "$0")/../.." && pwd)
H=$1; M=${2:-kdialog}; S=${3:-90}
RUN="$TREE/tools/remote/nuc-run.sh"
tar -C "$TREE/tools" -cz inputdiag | $RUN "$H" 'rm -rf /tmp/eye && mkdir -p /tmp/eye && tar -xz -C /tmp/eye' || exit 1
$RUN "$H" "sudo bash /tmp/eye/inputdiag/eye-diag.sh $M $S"
O="$TREE/scratch/eye-diag-$H"; rm -rf "$O"; mkdir -p "$O"
$RUN "$H" 'cat /tmp/eye-diag.tar.gz' | tar -xz -C "$O" && echo "fetched: $O/eye-diag (summary.txt, client.txt, evdev.txt, shot-*.png)"
