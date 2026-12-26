#!/bin/bash
# The updater end to end in QEMU (w28-u; docs/updater.md), as root in WSL after a build
# (cargo + make build) and the broken test kernel (scratch/w28u/broken.efi:
# HYDRA_TEST_BROKEN_KERNEL=1 CARGO_TARGET_DIR=target-broken cargo build ..., in its own target
# directory so that the tree's kernel stays the good one; build-packages.sh refuses it
# without HYDRA_PACKAGE_BROKEN_TEST_KERNEL=1):
#
#   bash tools/updater/test/vm-test.sh [--keep] [--migrate]
#
# An installed system (tools/remote/test/trial-disk.py: GPT, a 512 MiB EFI partition with
# the tree's unstamped kernel and \bin, the pool copied into partition 2; the copy is made
# once and kept as /root/pool/os159u/base.qcow2 in the QEMU root, each run uses an overlay),
# q35 with AHCI, a writable UEFI variable store, the TCO watchdog live. One VM, many boots:
#  1. setup (Hydra console): a throwaway SSH key (add-lab-key); then everything over SSH:
#  2. hydra-tools from the repository's file, hydra-update setup (the TEST key), apt-get
#     install hydra-system: version N (0.28.1) is staged as a trial
#  3. restart: the trial boot comes up and promotes N by itself; its boot files are its own
#  4. a normal restart: N is the default
#  5. N+1 (0.28.2) published; apt-get update && apt-get upgrade: staged, pool files updated
#  6. restart: N+1 promoted; previous.efi is N
#  7. N+2 (0.28.3: all four packages, its kernel broken on purpose: it panics 20 s into the boot) published and
#     upgraded; restart: the trial panics, the firmware starts N+1, the failure is recorded
#  8. hydra-update rollback: the Hydra packages back to N+1 (pool files, the kernel package);
#     N+2 pinned out, so an upgrade proposes none of it
#  9. a normal restart: N+1 runs; power off
# Results: W28U-STEP lines in scratch/w28u/vm-result.txt (and the serial log vm.log there).
# Ends with W28U-VM OK or W28U-VM FAIL. --keep keeps the run's overlay. --migrate instead:
# after the setup boot, tools/updater/nuc-migrate.sh as the lead runs it for the NUC (-n,
# then -r with the repository tree), the trial's promotion and a normal restart.
set -u
TREE=$(cd "$(dirname "$0")/../../.." && pwd)
R=/opt/u2604
TAG=os159u
VD=/root/pool/$TAG            # in the QEMU root
W=/root/w28u                   # WSL's disk: packages, repository, keys
OUT=$TREE/scratch/w28u
HP=18959; SP=12259
KEEP=0; MIGRATE=0
for a in "$@"; do case $a in --keep) KEEP=1 ;; --migrate) MIGRATE=1 ;; esac; done
mkdir -p "$OUT" "$W"
RES=$OUT/vm-result.txt; : > "$RES"
say() { echo "$(date +%T) $*" | tee -a "$RES"; }
step() { say "W28U-STEP $1: $2 ${3:-}"; [ "$2" = PASS ] || FAILS=$((FAILS + 1)); }
FAILS=0
die() { say "W28U-VM FAIL: $*"; cleanup; exit 1; }
QPID=""; HPID=""
cleanup() {
    [ -n "$HPID" ] && kill "$HPID" 2>/dev/null
    if [ -n "$QPID" ] && kill -0 "$QPID" 2>/dev/null; then s "sync; sudo poweroff -f" >/dev/null 2>&1; sleep 20; kill "$QPID" 2>/dev/null; fi
    [ -f "$R/tmp/$TAG/vm.log" ] && tr -d '\000\r' < "$R/tmp/$TAG/vm.log" > "$OUT/vm.log"
    [ $KEEP = 1 ] || rm -f "$R$VD/run.qcow2" "$R$VD/vars.fd"
}
mountpoint -q $R/proc || mount -t proc proc $R/proc
for m in sys dev dev/pts; do mountpoint -q $R/$m || mount --bind /$m $R/$m; done
mkdir -p $R/mnt/e; mountpoint -q $R/mnt/e || mount --bind /mnt/e $R/mnt/e
[ -f "$TREE/dist/x86_64/bootx64.efi" ] && [ -d "$TREE/esp/bin" ] || die "build first (dist/x86_64/bootx64.efi, esp/bin)"
export HYDRA_REPO_TEST_KEY=1  # make-repo.sh: the test key has no passphrase
[ -f "$OUT/broken.efi" ] || die "no $OUT/broken.efi (HYDRA_TEST_BROKEN_KERNEL=1 CARGO_TARGET_DIR=target-broken cargo build --release --target x86_64-unknown-uefi, then copy its hydra.efi there)"

# 0. Packages N, N+1, N+2 (broken kernel), the TEST key, the repository (N only), the SSH key
B=$TREE/tools/updater
rm -rf "$W/debs1" "$W/debs2" "$W/debs3" "$W/serve"
bash $B/build-packages.sh --version 0.28.1 --out "$W/debs1" | tail -1 || die "packages N"
bash $B/build-packages.sh --version 0.28.2 --out "$W/debs2" | tail -1 || die "packages N+1"
HYDRA_PACKAGE_BROKEN_TEST_KERNEL=1 bash $B/build-packages.sh --version 0.28.3 --kernel "$OUT/broken.efi" --only hydra-kernel,hydra-tools,hydra-desktop-config,hydra-system --out "$W/debs3" | tail -1 || die "packages N+2"
FPR=$(bash $B/make-test-key.sh | tail -1); [ ${#FPR} = 40 ] || die "test key"
mkdir -p "$W/serve"; REPO=$W/serve/repo
bash $B/make-repo.sh "$REPO" /root/hydra-update-testkey "$FPR" "$W"/debs1/*.deb | tail -1 || die "repo N"
cp "$REPO/hydra-archive-keyring.asc" "$W/serve/key.asc"
mkdir -p "$W/ssh"; [ -f "$W/ssh/lab" ] || ssh-keygen -q -t ed25519 -N '' -f "$W/ssh/lab" -C w28u-vm-test
cp "$W/ssh/lab.pub" "$W/serve/lab.pub"; cp "$B/test/vm-guest.py" "$W/serve/g.py"
(cd "$W/serve" && exec python3 -m http.server $HP --bind 127.0.0.1 >/dev/null 2>&1) & HPID=$!
id_of() { read -r i _ < "$1/STAMP"; echo "$i"; }
X=$(mktemp -d); for n in 1 2 3; do dpkg-deb -x "$W"/debs$n/hydra-kernel_*.deb "$X/$n"; done
ID1=$(id_of "$X/1/usr/lib/hydra/kernel"); ID2=$(id_of "$X/2/usr/lib/hydra/kernel"); ID3=$(id_of "$X/3/usr/lib/hydra/kernel"); rm -rf "$X"
say "kernels: N=0.28.1 $ID1, N+1=0.28.2 $ID2, N+2=0.28.3 $ID3 (broken); test key $FPR"

# 1. The installed system (made once), this run's overlay and variable store
mkdir -p "$R$VD" "$R/tmp/$TAG"
if [ ! -f "$R$VD/base.qcow2" ]; then
    say "making the installed-system disk (the pool is copied once: minutes)"
    cp "$TREE/dist/x86_64/bootx64.efi" "$R$VD/k0.efi"; rm -rf "$R$VD/bin0"; cp -r "$TREE/esp/bin" "$R$VD/bin0"
    chroot $R python3 /mnt/e/${TREE#/mnt/e/}/tools/remote/test/trial-disk.py /root/pool/hydrapool.qcow2 $VD/base.qcow2 $VD/k0.efi $VD/bin0 512 --all-bin \
        || die "trial-disk.py"
    rm -rf "$R$VD/bin0" "$R$VD/k0.efi"
fi
rm -f "$R$VD/run.qcow2" "$R$VD/vars.fd" "$R/tmp/$TAG/vm.log"
chroot $R qemu-img create -q -f qcow2 -F qcow2 -b $VD/base.qcow2 $VD/run.qcow2 || die "overlay"
ADD="linux chroot /ubuntu /usr/bin/bash -c 'curl -fsS http://10.0.2.2:$HP/lab.pub -o /tmp/lab.pub && echo hydra | sudo -S add-lab-key /tmp/lab.pub 2>&1 | tail -2; echo ADDKEY_END'"
chroot $R /usr/local/bin/vmslot /bin/bash -c "cd /mnt/e/${TREE#/mnt/e/} && HYDRA_QEMU_EXTRA='-global ICH9-LPC.noreboot=off' timeout 9000 python3 tools/hydra_run.py --accel kvm --smp 2 --mem 6G --shared-host --machine q35 --disk-bus ahci --no-cd --efivars $VD/vars.fd --disk $VD/run.qcow2 --allow-reboot --hostfwd tcp:127.0.0.1:$SP-:22 --log /tmp/$TAG/vm.log --wait 8800 --prompt 'hydra:/bin\$ ' --until 'W28U-NEVER' \"\$0\"" "$ADD" > "$R/tmp/$TAG/harness.txt" 2>&1 &
QPID=$!

s() { ssh -i "$W/ssh/lab" -p $SP -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=10 -o ServerAliveInterval=5 -o ServerAliveCountMax=3 -o BatchMode=yes hydra-lab@127.0.0.1 "$@"; }
boot_id() { s "cat /proc/sys/kernel/random/boot_id 2>/dev/null || awk '/^btime/{print \$2}' /proc/stat" 2>/dev/null; }
wait_ssh() { # TIMEOUT [OLD_BOOT_ID]
    local end=$(( $(date +%s) + $1 )) b
    while [ "$(date +%s)" -lt $end ]; do
        kill -0 $QPID 2>/dev/null || return 1
        b=$(boot_id); if [ -n "$b" ] && [ "$b" != "${2:-}" ]; then BOOT=$b; return 0; fi
        sleep 10
    done
    return 1
}
guest() { s "curl -fsS http://10.0.2.2:$HP/g.py -o /tmp/g.py && sudo python3 /tmp/g.py esp" 2>&1 | tee -a "$RES"; }
state() { s "python3 -c 'import json; s=json.load(open(\"/var/lib/hydra-update/state.json\")); print($1)'" 2>/dev/null; }
restart() { # NAME: reboot -f and wait for the next boot's ssh
    local old=$BOOT
    timeout 30 ssh -i "$W/ssh/lab" -p $SP -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=10 -o BatchMode=yes hydra-lab@127.0.0.1 "sync; (sleep 2; sudo reboot -f) >/dev/null 2>&1 &" >/dev/null 2>&1
    sleep 15
    wait_ssh 1500 "$old" || die "$1: no ssh after the restart"
    say "$1: back (boot $BOOT)"
}
wait_state() { # EXPR VALUE TIMEOUT
    local end=$(( $(date +%s) + $3 ))
    while [ "$(date +%s)" -lt $end ]; do [ "$(state "$1")" = "$2" ] && return 0; sleep 10; done
    return 1
}

# 2. First boot: the key, then the bootstrap over SSH
BOOT=""
wait_ssh 1200 || die "no ssh after the setup boot"
say "setup boot up (boot $BOOT)"
if [ $MIGRATE = 1 ]; then
    # The NUC's way (tools/updater/nuc-migrate.sh): checks, the repository tree copied over as
    # file:/var/lib/hydra-repo, hydra-tools from the file, setup, hydra-system; then restarts
    KH=$W/ssh/known_hosts; rm -f "$KH"
    bash $B/nuc-migrate.sh -p $SP -k "$W/ssh/lab" -K "$KH" -n 127.0.0.1 - "$REPO/hydra-archive-keyring.asc" "$FPR" "$W"/debs1/hydra-tools_0.28.1_all.deb > "$OUT/migrate-n.txt" 2>&1
    cat "$OUT/migrate-n.txt" >> "$RES"
    grep -q "NUC-MIGRATE OK (checks only)" "$OUT/migrate-n.txt" && step migrate-check PASS "$(grep 'MiB free' "$OUT/migrate-n.txt")" || step migrate-check FAIL
    bash $B/nuc-migrate.sh -p $SP -k "$W/ssh/lab" -K "$KH" -r "$REPO" 127.0.0.1 - "$REPO/hydra-archive-keyring.asc" "$FPR" "$W"/debs1/hydra-tools_0.28.1_all.deb > "$OUT/migrate.txt" 2>&1
    cat "$OUT/migrate.txt" >> "$RES"
    grep -q "^NUC-MIGRATE OK$" "$OUT/migrate.txt" && step migrate PASS "staged by nuc-migrate.sh" || step migrate FAIL
    restart migrate-trial
    wait_state 's["active"]["id"]' "$ID1" 900 && step migrate-promote PASS || step migrate-promote FAIL "$(state 's')"
    restart migrate-normal
    G=$(guest); echo "$G" | grep -q "stamp=id=$ID1 version=0.28.1 bootbin=\\\\hydra\\\\kbin\\\\$ID1" && echo "$G" | grep -q "previous=unstamped" && step migrate-normal PASS || step migrate-normal FAIL
    s "sudo hydra-update status" >> "$RES" 2>&1
    cleanup
    if [ $FAILS = 0 ]; then say "W28U-VM OK (migrate)"; else say "W28U-VM FAIL ($FAILS steps)"; exit 1; fi
    exit 0
fi
s "curl -fsS http://10.0.2.2:$HP/repo/pool/main/hydra-tools_0.28.1_all.deb -o /tmp/ht.deb && curl -fsS http://10.0.2.2:$HP/key.asc -o /tmp/key.asc && sudo apt-get install -y -q /tmp/ht.deb 2>&1 | tail -3 && sudo hydra-update setup http://10.0.2.2:$HP/repo/ /tmp/key.asc $FPR" 2>&1 | tee -a "$RES" | grep -q "HYDRA-UPDATE SETUP OK" \
    && step bootstrap PASS || step bootstrap FAIL
G=$(guest); echo "$G" | grep -q "W28U-GUEST default=unstamped" && echo "$G" | grep -q "stamp=id=none" && step setup PASS "an installed system with an unstamped kernel" || step setup FAIL "$G"
# (Ubuntu's own sources off in this overlay: apt sees Hydra's repository only, so an upgrade
# touches Hydra's packages only and the test needs no Internet)
s "sudo mkdir -p /etc/apt/w28u-off && for f in /etc/apt/sources.list /etc/apt/sources.list.d/*; do case \$f in *hydra.sources) ;; *) [ -f \$f ] && sudo mv \$f /etc/apt/w28u-off/ ;; esac; done; ls /etc/apt/sources.list.d" | tee -a "$RES"
s "sudo apt-get update 2>&1 | grep -i -E 'hydra|err|sig' | head -5; sudo DEBIAN_FRONTEND=noninteractive apt-get install -y hydra-system 2>&1 | tail -12" > "$OUT/apt-N.txt" 2>&1
cat "$OUT/apt-N.txt" >> "$RES"
grep -q "HYDRA-UPDATE KERNEL STAGED 0.28.1" "$OUT/apt-N.txt" && step install-N PASS "apt-get install hydra-system staged kernel N" || step install-N FAIL "see apt-N.txt"
G=$(guest)
echo "$G" | grep -q "trial=$ID1/0.28.1" && echo "$G" | grep -qE "kbin=(.*,)?$ID1:[0-9]+(,|$)" && echo "$G" | grep -q "default=unstamped" \
    && step staged-N PASS "trial.efi = N, \\hydra\\kbin\\$ID1 complete, the default untouched" || step staged-N FAIL
s "test -f /run/reboot-required" && step reboot-required PASS || step reboot-required FAIL

# 3. The trial boot: promoted by itself
restart trial-N
G=$(guest)
echo "$G" | grep -q "\"trial_boot\": true" && echo "$G" | grep -q "stamp=id=$ID1" && step trial-N-boot PASS "trial boot of N, boot files from $(echo "$G" | sed -n 's/.*bootbin=\([^ ]*\).*/\1/p')" || step trial-N-boot FAIL
wait_state 's["active"]["id"]' "$ID1" 900 && step promote-N PASS "promoted by the boot step" || step promote-N FAIL "$(state 's')"
G=$(guest); echo "$G" | grep -q "default=$ID1/0.28.1" && echo "$G" | grep -q "previous=unstamped" && step promoted-N-esp PASS || step promoted-N-esp FAIL

# 4. A normal restart: N is the default kernel, with its own boot files
restart normal-N
G=$(guest)
echo "$G" | grep -q "\"trial_boot\": false" && echo "$G" | grep -q "stamp=id=$ID1 version=0.28.1 bootbin=\\\\hydra\\\\kbin\\\\$ID1" \
    && step normal-N PASS "N runs as the default, boot files from \\hydra\\kbin\\$ID1" || step normal-N FAIL

# 5. N+1 through plain apt
bash $B/make-repo.sh "$REPO" /root/hydra-update-testkey "$FPR" "$W"/debs2/*.deb | tail -1
s "sudo apt-get update 2>&1 | tail -2; sudo DEBIAN_FRONTEND=noninteractive apt-get -y upgrade 2>&1 | tail -12; sleep 20; cat /usr/lib/hydra/VERSION; sudo grep 'refresh:' /var/log/hydra-update.log | tail -4" > "$OUT/apt-N1.txt" 2>&1
cat "$OUT/apt-N1.txt" >> "$RES"
grep -q "HYDRA-UPDATE KERNEL STAGED 0.28.2" "$OUT/apt-N1.txt" && grep -qx "0.28.2" "$OUT/apt-N1.txt" && grep -q "refresh: 3 step(s), 0 failed" "$OUT/apt-N1.txt" \
    && step upgrade-N1 PASS "apt upgrade: kernel N+1 staged, pool files 0.28.2, refresh ran" || step upgrade-N1 FAIL
restart trial-N1
wait_state 's["active"]["id"]' "$ID2" 900 && step promote-N1 PASS || step promote-N1 FAIL "$(state 's')"
G=$(guest); echo "$G" | grep -q "default=$ID2/0.28.2" && echo "$G" | grep -q "previous=$ID1/0.28.1" && step promoted-N1-esp PASS "previous.efi = N" || step promoted-N1-esp FAIL

# 7. N+2: broken on purpose
bash $B/make-repo.sh "$REPO" /root/hydra-update-testkey "$FPR" "$W"/debs3/*.deb | tail -1
s "sudo apt-get update 2>&1 | tail -1; sudo DEBIAN_FRONTEND=noninteractive apt-get -y upgrade 2>&1 | tail -8; cat /usr/lib/hydra/VERSION" > "$OUT/apt-N2.txt" 2>&1
cat "$OUT/apt-N2.txt" >> "$RES"
grep -q "HYDRA-UPDATE KERNEL STAGED 0.28.3" "$OUT/apt-N2.txt" && grep -qx "0.28.3" "$OUT/apt-N2.txt" && step upgrade-N2 PASS "the broken kernel staged, pool files 0.28.3" || step upgrade-N2 FAIL
L0=$(tr -d '\000' < "$R/tmp/$TAG/vm.log" | wc -c)
restart fallback-N2
# (the broken trial may answer on ssh for a few seconds before its panic: wait for the boot
# after it, the previous kernel's)
end=$(( $(date +%s) + 900 ))
while [ "$(date +%s)" -lt $end ]; do
    s "cat /run/hydra/kernel-stamp; cat /run/hydra/boot-image" 2>/dev/null | grep -q "id=$ID2" && break
    say "fallback-N2: the running kernel is not N+1 yet ($(s 'head -1 /run/hydra/kernel-stamp' 2>/dev/null || echo 'no ssh'))"
    sleep 15
done
BOOT=$(boot_id)
G=$(guest)
tr -d '\000' < "$R/tmp/$TAG/vm.log" | tail -c +$L0 | grep -a -m1 "HYDRA_TEST_BROKEN_KERNEL" | tee -a "$RES" | grep -q . && step broken-panicked PASS "the trial of N+2 panicked" || step broken-panicked FAIL "no panic line"
echo "$G" | grep -q "stamp=id=$ID2" && echo "$G" | grep -q "\"trial_boot\": false" && step fallback-N2 PASS "N+1 runs again by itself" || step fallback-N2 FAIL
wait_state 's["failed"][-1]["id"]' "$ID3" 300 && step failure-recorded PASS "$(state 's["failed"][-1]["why"]')" || step failure-recorded FAIL "$(state 's')"
G=$(guest); echo "$G" | grep -q "default=$ID2/0.28.2" && echo "$G" | grep -q "trial_entry\": null" && step fallback-esp PASS "the default is still N+1, no trial entry left" || step fallback-esp FAIL
s "sudo hydra-update status" | tee -a "$RES" > /dev/null

# 8. Rollback of the Hydra packages
s "sudo hydra-update rollback -y 2>&1 | tail -6; cat /usr/lib/hydra/VERSION; dpkg-query -W hydra-kernel hydra-tools hydra-system hydra-desktop-config" > "$OUT/rollback.txt" 2>&1
cat "$OUT/rollback.txt" >> "$RES"
grep -qx "0.28.2" "$OUT/rollback.txt" && grep -q "hydra-kernel	0.28.2" "$OUT/rollback.txt" && grep -q "hydra-tools	0.28.2" "$OUT/rollback.txt" && grep -q "hydra-system	0.28.2" "$OUT/rollback.txt" \
    && step rollback PASS "packages back to N+1 (pool files 0.28.2)" || step rollback FAIL
[ "$(state 's["pending"]')" = None ] && step rollback-no-trial PASS "kernel N+1 is the default already: nothing staged" || step rollback-no-trial FAIL
# review 1 P3: the versions rolled back from are pinned out: an upgrade (by hand or AUTO)
# does not bring them back
s "cat /etc/apt/preferences.d/hydra-rollback; sudo apt-get -s -o Debug::NoLocking=1 full-upgrade > /tmp/sim.txt 2>&1; echo \"sim-rc=\$?\"; grep '^Inst hydra-' /tmp/sim.txt; echo sim-done" > "$OUT/pins.txt" 2>&1
cat "$OUT/pins.txt" >> "$RES"
grep -q "Pin: version 0.28.3" "$OUT/pins.txt" && grep -qx "sim-rc=0" "$OUT/pins.txt" && grep -q "^sim-done" "$OUT/pins.txt" && ! grep -q "^Inst hydra-" "$OUT/pins.txt" \
    && step rollback-pinned PASS "0.28.3 pinned out: an upgrade proposes no Hydra package" || step rollback-pinned FAIL

# 9. A last normal restart
restart normal-N1
G=$(guest); echo "$G" | grep -q "stamp=id=$ID2 version=0.28.2 bootbin=\\\\hydra\\\\kbin\\\\$ID2" && step normal-N1 PASS || step normal-N1 FAIL
s "sudo hydra-update status; sudo tail -25 /var/log/hydra-update.log" >> "$RES" 2>&1
cleanup
tr -d '\000' < "$OUT/vm.log" | grep -a -E "\[boot\] boot files: (this kernel|an unstamped|kernel )" | sort | uniq -c | tee -a "$RES"
if [ $FAILS = 0 ]; then say "W28U-VM OK"; else say "W28U-VM FAIL ($FAILS steps)"; exit 1; fi
