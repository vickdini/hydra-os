#!/bin/bash
# Moves an installed Hydra (the NUC) from manual update sessions to the updater (w28-u;
# docs/updater.md, "Moving the NUC to the updater"). Run from the lead's machine (WSL) with
# the lab key, as for nuc-push.sh. Nothing restarts: the new kernel is staged as a trial
# and tried at the next restart, which the lead (or the user) starts when ready.
#
#   nuc-migrate.sh [-p PORT] [-k KEY] [-K KNOWN_HOSTS] [-n] [-r DIR] HOST REPO_URL KEYFILE FINGERPRINT TOOLS_DEB
#
#   REPO_URL     the repository as the machine reaches it (http://LAN-ADDRESS:PORT/ of a
#                static server, or the chosen hosting)
#   KEYFILE      the archive key's PUBLIC half (ASCII armour); FINGERPRINT: its 40 hex digits
#   TOOLS_DEB    hydra-tools_V_all.deb (the same one the repository holds): the bootstrap
#   -n           check only (the EFI partition's free space, the versions): change nothing
#   -r DIR       copy the repository tree DIR (make-repo.sh's REPO) to the machine first, as
#                /var/lib/hydra-repo, and use REPO_URL file:/var/lib/hydra-repo/ (no server
#                needed: the lab's first test; give "-" as REPO_URL)
#
# Steps (each prints its result; the last line is NUC-MIGRATE OK or NUC-MIGRATE FAIL):
#   1. checks: an installed system (EFI partition found), its free space (a kernel and its
#      boot files need about 82 MiB, room for the promotion included; the old trial.efi's room counts), hydra-trial there
#   2. hydra-tools from TOOLS_DEB (apt-get install ./FILE: its dependencies are there already)
#   3. hydra-update setup REPO_URL KEYFILE FINGERPRINT (the key into /etc/apt/keyrings, a
#      signed-by sources entry)
#   4. apt-get update; apt-get install hydra-system: hydra-kernel's postinst stages the
#      kernel as a trial (\hydra\kbin\ID, \EFI\hydra\trial.efi, BootNext once)
#   5. hydra-update status
# Then, when ready: nuc-run.sh HOST "sync; sudo reboot -f" (or Restart in KDE) and, after it,
# nuc-run.sh HOST sudo hydra-update status: "default kernel (packaged): V".
set -u -o pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
RUNOPTS=(); CHECK=0; LREPO=""
while getopts "p:k:K:nr:" o; do case $o in p|k|K) RUNOPTS+=("-$o" "$OPTARG") ;; n) CHECK=1 ;; r) LREPO=$OPTARG ;; *) exit 2 ;; esac; done
shift $((OPTIND - 1))
[ $# = 5 ] || { sed -n '6,18p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
HOST=$1; URL=$2; KEYF=$3; FPR=$4; DEB=$5
run() { "$HERE/../remote/nuc-run.sh" "${RUNOPTS[@]}" "$HOST" "$@"; }
fail() { echo "nuc-migrate: $*"; echo "NUC-MIGRATE FAIL"; exit 1; }
[ -r "$KEYF" ] && grep -q "BEGIN PGP PUBLIC KEY BLOCK" "$KEYF" || fail "$KEYF is not an armoured public key"
grep -q "PRIVATE" "$KEYF" && fail "$KEYF holds a private key"
[[ $FPR =~ ^[0-9A-Fa-f]{40}$ ]] || fail "the fingerprint must be 40 hex digits"
[ -r "$DEB" ] && [[ $(basename "$DEB") == hydra-tools_*_all.deb ]] || fail "TOOLS_DEB must be a hydra-tools_V_all.deb"

echo "== 1. checks"
run 'sudo bash -s' <<'EOS' || fail "checks"
export MTOOLS_SKIP_CHECK=1
d=$(cat /run/hydra/boot-disk 2>/dev/null); [ -n "$d" ] || { echo "no /run/hydra/boot-disk: not started from a disk"; exit 1; }
s=$(sfdisk -J /dev/$d | python3 -c 'import json,sys;t=json.load(sys.stdin)["partitiontable"];p=[p for p in t["partitions"] if p["type"].upper()=="C12A7328-F81F-11D2-BA4B-00A0C93EC93B"][0];print(p["start"]*t.get("sectorsize",512))')
I=/dev/$d@@$s
mdir -b -i $I ::/EFI/hydra/hydra.efi >/dev/null || { echo "no \\EFI\\hydra\\hydra.efi: not an installed Hydra"; exit 1; }
free=$(mdir -i $I ::/ | sed -n 's/^ *\([0-9 ]*\) bytes free.*/\1/p' | tr -d ' ')
echo "EFI partition $I: $((free / 1048576)) MiB free; \\bin: $(mdir -b -i $I ::/bin | wc -l) files; kbin: $(mdir -b -i $I ::/hydra/kbin 2>/dev/null | wc -l)"
[ "$free" -gt $((90 << 20)) ] || { echo "LESS THAN 90 MiB FREE: make room first (old \\logs? a stale trial.efi: hydra-trial cancel)"; exit 1; }
command -v hydra-trial >/dev/null || { echo "no hydra-trial (install-remote.sh)"; exit 1; }
echo "running: $(cat /run/hydra/boot-image) $(cat /run/hydra/kernel-stamp 2>/dev/null | tr '\n' ' ')"
dpkg-query -W 'hydra-*' 2>/dev/null || echo "no Hydra packages yet"
echo CHECKS-OK
EOS
[ $CHECK = 1 ] && { echo "NUC-MIGRATE OK (checks only)"; exit 0; }

if [ -n "$LREPO" ]; then
    echo "== 1b. the repository tree onto the machine (/var/lib/hydra-repo)"
    [ -f "$LREPO/dists/hydra/InRelease" ] || fail "$LREPO is not a repository tree (no dists/hydra/InRelease)"
    tar -C "$LREPO" -cf - dists pool | run "sudo rm -rf /var/lib/hydra-repo.new && sudo mkdir -p /var/lib/hydra-repo.new && sudo tar --no-same-owner -C /var/lib/hydra-repo.new -xf - && sudo chown -R root:root /var/lib/hydra-repo.new && sudo chmod -R go-w /var/lib/hydra-repo.new && sudo rm -rf /var/lib/hydra-repo && sudo mv /var/lib/hydra-repo.new /var/lib/hydra-repo && sudo chmod -R a+rX /var/lib/hydra-repo && ls /var/lib/hydra-repo/pool/main | wc -l" || fail "copy the repository"
    URL=file:/var/lib/hydra-repo/
fi

# Files for root go into a fresh private directory (mktemp -d, 0700): no other user can put
# or swap a file there (review 1 P4); every step's exit code is its command's, not tail's (P7)
D=$(run 'mktemp -d /tmp/hydra-migrate.XXXXXXXX') || fail "mktemp on the machine"
D=$(echo "$D" | tr -d '\r' | tail -1)
[[ $D =~ ^/tmp/hydra-migrate\.[A-Za-z0-9]{8}$ ]] || fail "mktemp gave '$D'"
cleanup() { run "rm -rf '$D'" >/dev/null 2>&1 || true; }
trap cleanup EXIT

echo "== 2. hydra-tools"
N=$(basename "$DEB")
run "cat > '$D/$N'" < "$DEB" || fail "copy $N"
run "sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q -o Dpkg::Options::=--force-confold '$D/$N' > '$D/apt2.log' 2>&1; rc=\$?; tail -4 '$D/apt2.log'; [ \$rc = 0 ] && test -x /usr/sbin/hydra-update" || fail "hydra-tools not installed"

echo "== 3. the repository"
run "cat > '$D/hydra-archive.asc'" < "$KEYF" || fail "copy the key"
S=$(run "sudo hydra-update setup '$URL' '$D/hydra-archive.asc' $FPR" 2>&1); echo "$S"
grep -q "HYDRA-UPDATE SETUP OK" <<< "$S" || fail "setup"

echo "== 4. hydra-system (the kernel is staged as a trial)"
O=$(mktemp); trap 'cleanup; rm -f "$O"' EXIT
run "sudo apt-get update -q > '$D/upd.log' 2>&1; rc=\$?; tail -3 '$D/upd.log'; [ \$rc = 0 ] || exit \$rc; sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold hydra-system > '$D/apt4.log' 2>&1; rc=\$?; tail -15 '$D/apt4.log'; exit \$rc" \
    | tee "$O" >&2 || fail "apt-get update / install hydra-system"
if ! grep -q "HYDRA-UPDATE KERNEL STAGED" "$O"; then
    # A second run (the same version installed already: apt runs no postinst): stage it again
    # (a first staging that failed, e.g. no room, is retried; review 2 Q8), then it must be
    # staged or the default from before (P6)
    run "sudo hydra-update kernel-stage /usr/lib/hydra/kernel 2>&1 | tail -3"
    run "v=\$(dpkg-query -W -f '\${Version}' hydra-kernel); sudo hydra-update status | grep -F -e \"staged kernel: \$v (\" -e \"default kernel (packaged): \$v (\"" \
        || fail "the kernel was not staged (sudo tail /var/log/hydra-update.log)"
    echo "(hydra-kernel was installed already: staged or the default from an earlier run)"
fi

echo "== 5. status"
run "sudo hydra-update status; sudo hydra-trial status | tail -4"
echo "next: restart when ready (nuc-run.sh $HOST 'sync; sudo reboot -f'); the trial promotes itself once sshd or the desktop is up"
echo "NUC-MIGRATE OK"
