#!/bin/bash
# The updater's EFI-partition steps against a FAT image (w28-u), as root in WSL or Linux with
# mtools, dpkg-deb and python3: no VM, no firmware (a stand-in hydra-trial copies the files
# the way the real one does and answers its last lines).
#
#   esp-test.sh DEBDIR      (DEBDIR: hydra-tools + hydra-kernel debs of two versions, e.g. by
#                            build-packages.sh --version 0.28.1 and 0.28.2)
#
# Checks: staging writes \hydra\kbin\ID (every file, FILES.TXT last and equal) and the trial;
# staging again changes nothing; the trial boot that is up promotes it (state, previous);
# the next version's staging removes no kbin directory a kernel on the partition uses and
# removes the others; a fallback (BootNext used, the old kernel runs) is recorded as failed
# and the trial cancelled; not enough space refuses before anything is written; a stick
# (\hydra\live) or no EFI partition stages nothing. Review 1: a staged kernel 2 keeps its
# boot files when kernel 3's staging stops half way (B1); an APT run that stages another
# kernel during the boot step's settle time stops the promotion (B2); a trial whose stamp
# the old kernel's boot sees is a failure, not an adoption (B3); setup's fingerprint check
# fails closed (P1). Review 2: a staged kernel is cancelled for a new one only when that
# makes room (R1); refresh-running counts as pending, a failing step is one event (Q3, Q4);
# an empty fingerprint is refused (Q2). Ends with ESP-TEST OK.
set -u
DEBS=$1
T=$(mktemp -d /tmp/w28u-esp.XXXXXX); trap 'rm -rf "$T"' EXIT
export MTOOLS_SKIP_CHECK=1
fail() { echo "ESP-TEST FAIL: $*"; exit 1; }
ok() { echo "ok: $*"; }
V1=$(ls "$DEBS"/hydra-kernel_*_amd64.deb | sort -V | head -1); V2=$(ls "$DEBS"/hydra-kernel_*_amd64.deb | sort -V | tail -1)
[ "$V1" != "$V2" ] || fail "two hydra-kernel versions needed in $DEBS"
TOOLS=$(ls "$DEBS"/hydra-tools_*_all.deb | sort -V | tail -1)
R=$T/root; mkdir -p "$R/run/hydra" "$R/k1" "$R/k2"
dpkg-deb -x "$TOOLS" "$R"
# (ESP_TEST_HU=FILE: another hydra-update, e.g. an older one, to see a check fail)
[ -n "${ESP_TEST_HU:-}" ] && cp "$ESP_TEST_HU" "$R/usr/sbin/hydra-update"
dpkg-deb -x "$V1" "$R/k1"; dpkg-deb -x "$V2" "$R/k2"
K1=$R/k1/usr/lib/hydra/kernel; K2=$R/k2/usr/lib/hydra/kernel
read -r ID1 VER1 < "$K1/STAMP"; read -r ID2 VER2 < "$K2/STAMP"
echo "kernel 1: $ID1 $VER1; kernel 2: $ID2 $VER2"

# The partition: an installed system's (an unstamped default kernel, \bin)
I=$T/esp.img
mkfs.vfat -F 32 -C "$I" $((512 * 1024)) >/dev/null
mmd -i "$I" ::/EFI ::/EFI/BOOT ::/EFI/hydra ::/bin ::/logs
python3 - "$K1/hydra.efi" "$T/old.efi" <<'PY'
import sys
d = open(sys.argv[1], "rb").read()
h = b"HYDRA-KSTAMP-01:"
o = d.index(h) + len(h)
open(sys.argv[2], "wb").write(d[:o] + b"\0" * 64 + d[o + 64:])
PY
mcopy -i "$I" "$T/old.efi" ::/EFI/hydra/hydra.efi; mcopy -i "$I" "$T/old.efi" ::/EFI/BOOT/BOOTX64.EFI
mcopy -i "$I" "$K1"/bin/hello.elf ::/bin/ 2>/dev/null || true
mmd -i "$I" ::/hydra ::/hydra/kbin ::/hydra/kbin/DEADBEEF; mcopy -i "$I" "$K1/STAMP" ::/hydra/kbin/DEADBEEF/x.elf

# The stand-in hydra-trial: install/promote/cancel/log on the image as the real one does
cat > "$T/hydra-trial" <<EOF
#!/bin/bash
echo "\$*" >> "$T/trial.calls"
case \$1 in
  install) [ -n "\${FAIL_INSTALL:-}" ] && { echo "hydra-trial: install failed (FAIL_INSTALL, test)"; exit 1; }
           k=\${@: -1}; mcopy -o -i "$I" "\$k" ::/EFI/hydra/trial.efi && echo "HYDRA-TRIAL INSTALLED" ;;
  promote) mcopy -n -i "$I" ::/EFI/hydra/hydra.efi "$T/g" && mcopy -o -i "$I" "$T/g" ::/EFI/hydra/previous.efi \
           && mcopy -n -i "$I" ::/EFI/hydra/trial.efi "$T/t" && mcopy -o -i "$I" "$T/t" ::/EFI/hydra/hydra.efi \
           && mcopy -o -i "$I" "$T/t" ::/EFI/BOOT/BOOTX64.EFI && echo "HYDRA-TRIAL PROMOTED" ;;
  cancel) echo "hydra-trial: no trial at the next start" ;;
  log) echo "== \\\\logs\\\\boot001.txt"; echo "[trial] trial boot: (stand-in log)" ;;
esac
EOF
chmod +x "$T/hydra-trial"
# (the trial entry 0004 with BootNext on it, unless a step says otherwise)
export HYDRA_UPDATE_TEST_EFIBOOT="0004 0004"
export HYDRA_UPDATE_ROOT=$R HYDRA_UPDATE_TEST_ESP=$I HYDRA_TRIAL=$T/hydra-trial HYDRA_UPDATE_NO_DAILY=1 HYDRA_UPDATE_TEST_SETTLE=6
HU="python3 $R/usr/sbin/hydra-update"
st() { python3 -c 'import json,sys; s=json.load(open(sys.argv[1])); print(eval(sys.argv[2]))' "$R/var/lib/hydra-update/state.json" "$1"; }
boot_as() { # TRIAL(0/1) ID UP
    printf 'found=1\ntrial=%s\nup=%s\ntrialwait=60\n' "$1" "$3" > "$R/run/hydra/watchdog"
    echo '\EFI\hydra\hydra.efi' > "$R/run/hydra/boot-image"
    printf 'id=%s\nversion=x\nbootbin=x\n' "$2" > "$R/run/hydra/kernel-stamp"
    [ "$3" = 1 ] && echo sshd > "$R/run/hydra/trial-ok" || rm -f "$R/run/hydra/trial-ok"
    rm -f "$R/var/lib/hydra-update/boot.done"
}
kbin_ok() { # ID KDIR: every file there and equal
    rm -rf "$T/back"; mkdir "$T/back"
    mcopy -n -s -i "$I" "::/hydra/kbin/$1/*" "$T/back/" || return 1
    for f in "$2"/bin/*; do cmp -s "$f" "$T/back/$(basename "$f")" || { echo "differs: $(basename "$f")"; return 1; }; done
    [ "$(ls "$T/back" | wc -l)" = "$(ls "$2/bin" | wc -l)" ]
}

# 1. Not an installed system: a stick, then no partition at all
touch "$R/run/hydra/live"
$HU kernel-stage "$K1" | grep -q "not staged" || fail "a live stick was staged on"
rm -f "$R/run/hydra/live"
HYDRA_UPDATE_TEST_ESP= HYDRA_UPDATE_ROOT=$R $HU kernel-stage "$K1" | grep -q "not staged" || fail "no partition: staged anyway"
mdir -b -i "$I" ::/hydra/kbin/$ID1 >/dev/null 2>&1 && fail "kbin written without a partition"
ok "no staging on a stick or without an EFI partition"

# 2. Staging version 1
boot_as 0 none 0
$HU kernel-stage "$K1" | tee "$T/s1" | tail -2
grep -q "HYDRA-UPDATE KERNEL STAGED $VER1" "$T/s1" || fail "kernel 1 not staged"
kbin_ok "$ID1" "$K1" || fail "kbin of kernel 1"
mcopy -n -i "$I" ::/EFI/hydra/trial.efi "$T/tr" && cmp -s "$T/tr" "$K1/hydra.efi" || fail "trial.efi is not kernel 1"
mcopy -n -i "$I" ::/EFI/hydra/hydra.efi "$T/d" && cmp -s "$T/d" "$T/old.efi" || fail "the default kernel changed at staging"
[ "$(st 's["pending"]["id"]')" = "$ID1" ] || fail "pending"
[ -f "$R/run/reboot-required" ] || fail "no reboot-required"
mdir -b -i "$I" ::/hydra/kbin/DEADBEEF >/dev/null 2>&1 && fail "an unused kbin directory was kept"
ok "kernel 1 staged as a trial, its boot files complete, the default untouched, the unused DEADBEEF removed"
$HU kernel-stage "$K1" > "$T/s2"; grep -q "complete already" "$T/s2" || fail "staging again rewrote the files"
ok "staging again: the boot files are complete already"

# 3. Its trial boot, up but unwell before the settle time is over: not promoted; then up and well: promoted
boot_as 1 "$ID1" 1
( sleep 3; sed -i 's/^up=1/up=1\nfeeding=a core service is unwell/' "$R/run/hydra/watchdog" ) &
$HU boot
wait
[ "$(st 's["pending"]["id"]')" = "$ID1" ] && ! grep -q '^promote' "$T/trial.calls" || fail "promoted although it became unwell"
grep -q "became unwell before its promotion" "$R/var/log/hydra-update.log" || fail "no unwell line"
ok "a trial that becomes unwell within the settle time is not promoted"
boot_as 1 "$ID1" 1
$HU boot
[ "$(st 's["active"]["id"]')" = "$ID1" ] && [ "$(st 's["pending"]')" = None ] || fail "not promoted: $(cat "$R/var/lib/hydra-update/state.json")"
mcopy -n -i "$I" ::/EFI/hydra/hydra.efi "$T/d" && cmp -s "$T/d" "$K1/hydra.efi" || fail "hydra.efi is not kernel 1"
[ -f "$R/run/reboot-required" ] && fail "reboot-required left"
grep -q "promoted $VER1" "$R/var/lib/hydra-update/state.json" || fail "no promoted event"
ok "the trial boot that came up promoted kernel 1"
$HU boot; [ "$(grep -c '^promote' "$T/trial.calls")" = 1 ] || fail "a second boot step of the same boot promoted again"
ok "the boot step runs once per boot"

# 4. Version 2: staged; then a fallback
boot_as 0 "$ID1" 0
$HU kernel-stage "$K2" | tail -1 | grep -q "STAGED $VER2" || fail "kernel 2 not staged"
kbin_ok "$ID2" "$K2" && kbin_ok "$ID1" "$K1" || fail "kbin dirs after staging 2"
ok "kernel 2 staged; kernel 1's boot files kept (it is the default)"
boot_as 0 "$ID1" 0
HYDRA_UPDATE_TEST_EFIBOOT="0004 0004" $HU boot; [ "$(st 's["pending"]["id"]')" = "$ID2" ] || fail "waiting: pending lost"
ok "a boot before the restart keeps it staged (BootNext still set)"
boot_as 0 "$ID1" 0
HYDRA_UPDATE_TEST_EFIBOOT="0004 -" $HU boot
[ "$(st 's["pending"]')" = None ] && [ "$(st 's["failed"][-1]["id"]')" = "$ID2" ] || fail "fallback not recorded"
[ "$(st 's["active"]["id"]')" = "$ID1" ] || fail "the active kernel changed on a fallback"
tail -1 "$T/trial.calls" | grep -q "^log" && grep -q "^cancel" "$T/trial.calls" || fail "no cancel/log on the fallback"
mdir -b -i "$I" ::/hydra/kbin/$ID2 >/dev/null 2>&1 && fail "the failed kernel's boot files were kept"
kbin_ok "$ID1" "$K1" || fail "kernel 1's boot files after the fallback"
ok "the fallback is recorded as failed, the trial cancelled, kernel 2's boot files removed, kernel 1's kept"

# 5. Not enough space: nothing written
dd if=/dev/zero of="$T/fill" bs=1M count=$(( $(mdir -i "$I" ::/ | sed -n 's/^ *\([0-9 ]*\) bytes free.*/\1/p' | tr -d ' ') / 1048576 - 20 )) status=none
mcopy -i "$I" "$T/fill" ::/fill.bin
$HU kernel-stage "$K2" > "$T/s3" 2>&1 && fail "staged without space"
grep -q "MiB free" "$T/s3" || fail "no space message: $(cat "$T/s3")"
mdir -b -i "$I" ::/hydra/kbin/$ID2 >/dev/null 2>&1 && fail "kbin written without space"
ok "not enough space: refused before writing ($(tail -1 "$T/s3"))"
mdel -i "$I" ::/fill.bin

# Kernel 3: kernel 1's code, another version, the same boot files
K3=$R/k3/usr/lib/hydra/kernel; mkdir -p "$K3/bin"; cp "$K2"/bin/* "$K3/bin/"
python3 "$R/usr/share/hydra/tools/updater/kstamp.py" stamp "$T/old.efi" "$K3/hydra.efi" 0.29.0 "$K3/bin" > "$K3/STAMP" || fail "kernel 3"
read -r ID3 VER3 < "$K3/STAMP"; echo "kernel 3: $ID3 $VER3"
calls() { grep -c "^$1" "$T/trial.calls"; }

# 6. B1: kernel 2 staged, then kernel 3's staging stops after the clean-up (hydra-trial
# install fails): kernel 2 stays staged with all of its boot files
boot_as 0 "$ID1" 0
$HU kernel-stage "$K2" | tail -1 | grep -q "STAGED $VER2" || fail "kernel 2 not staged again"
FAIL_INSTALL=1 $HU kernel-stage "$K3" > "$T/s4" 2>&1 && fail "kernel 3 staged although hydra-trial install failed"
[ "$(st 's["pending"]["id"]')" = "$ID2" ] || fail "B1: the pending kernel changed: $(st 's["pending"]')"
kbin_ok "$ID2" "$K2" || fail "B1: kernel 2's boot files went while it is still staged"
mcopy -n -i "$I" ::/EFI/hydra/trial.efi "$T/tr" && cmp -s "$T/tr" "$K2/hydra.efi" || fail "B1: trial.efi is not kernel 2"
$HU status | grep -q "NOT STAGED: kernel $VER3" || fail "P5: the failed staging is not in the status"
grep -q "stage-failed kernel $VER3" "$R/var/lib/hydra-update/state.json" || fail "P5: no stage-failed event"
ok "B1: kernel 3's staging stopped half way: kernel 2 still staged, its trial.efi and boot files whole; the failure in the status (P5)"
$HU kernel-stage "$K3" | tail -1 | grep -q "STAGED $VER3" || fail "kernel 3 not staged"
[ "$(st 's["pending"]["id"]')" = "$ID3" ] && kbin_ok "$ID3" "$K3" || fail "kernel 3's staging"
$HU status | grep -q "NOT STAGED" && fail "the stage error stayed after a good staging"
ok "kernel 3 staged after that"

# 7. B2: the trial boot of kernel 3 is up; during its settle time an APT run stages kernel 2:
# no promotion, kernel 2 stays staged with its boot files
boot_as 1 "$ID3" 1
np=$(calls promote)
HYDRA_UPDATE_TEST_SETTLE=12 $HU boot & BP=$!
sleep 5
$HU kernel-stage "$K2" > "$T/s5" 2>&1; tail -1 "$T/s5" | grep -q "STAGED $VER2" || fail "B2: kernel 2 not staged during the settle time: $(cat "$T/s5")"
wait $BP
[ "$(calls promote)" = "$np" ] || fail "B2: kernel 3 was promoted although kernel 2 was staged meanwhile"
grep -q "kernel $VER3 is no longer the staged kernel (now: $VER2 ($ID2)): not promoted" "$R/var/log/hydra-update.log" || fail "B2: no 'no longer the staged kernel' line"
[ "$(st 's["pending"]["id"]')" = "$ID2" ] && [ "$(st 's["active"]["id"]')" = "$ID1" ] || fail "B2: state after: $(st 's["pending"], s["active"]')"
kbin_ok "$ID2" "$K2" && kbin_ok "$ID1" "$K1" || fail "B2: boot files after"
ok "B2: an APT run in the settle time: no promotion, kernel 2 staged, its boot files whole"

# 8. B3: kernel 2's trial panics at once; the old kernel (hydra.efi = kernel 1) starts within
# seconds and sees the trial's kernel-stamp (stale: written 20 s before this boot-image):
# failed, not adopted; the same with a stamp as new as the boot-image
boot_as 0 "$ID2" 0
touch -d "@$(( $(date +%s) - 20 ))" "$R/run/hydra/kernel-stamp"
HYDRA_UPDATE_TEST_EFIBOOT="0004 -" $HU boot
[ "$(st 's["pending"]')" = None ] && [ "$(st 's["failed"][-1]["id"]')" = "$ID2" ] && [ "$(st 's["active"]["id"]')" = "$ID1" ] \
    || fail "B3: the stale stamp: $(st 's["pending"], s["active"], s["failed"][-1]')"
$HU kernel-stage "$K2" | tail -1 | grep -q "STAGED $VER2" || fail "kernel 2 not staged (B3 2)"
boot_as 0 "$ID2" 0
HYDRA_UPDATE_TEST_EFIBOOT="0004 -" $HU boot
[ "$(st 's["pending"]')" = None ] && [ "$(st 's["active"]["id"]')" = "$ID1" ] || fail "B3: adopted a kernel that is not hydra.efi"
ok "B3: the trial's stamp seen by the old kernel's boot: recorded as failed, never adopted"

# 9a. Review 2 R1: kernel 2 staged, kernel 3 has no room even if kernel 2 were cancelled:
# kernel 2 stays staged; with room only without kernel 2: kernel 2 cancelled, kernel 3 staged
fill_to() { # leave MiB free
    mdel -i "$I" ::/fill.bin 2>/dev/null || true
    local f; f=$(mdir -i "$I" ::/ | sed -n 's/^ *\([0-9 ]*\) bytes free.*/\1/p' | tr -d ' ')
    dd if=/dev/zero of="$T/fill" bs=1M count=$(( f / 1048576 - $1 )) status=none
    mcopy -i "$I" "$T/fill" ::/fill.bin
}
boot_as 0 "$ID1" 0
$HU kernel-stage "$K2" | tail -1 | grep -q "STAGED $VER2" || fail "R1: kernel 2 not staged"
fill_to 20
$HU kernel-stage "$K3" > "$T/s6" 2>&1 && fail "R1: kernel 3 staged without room"
grep -q "kernel $VER2 stays staged" "$T/s6" || fail "R1: no 'stays staged' message: $(tail -2 "$T/s6")"
[ "$(st 's["pending"]["id"]')" = "$ID2" ] && ! grep -q "canceled $VER2 (replaced" "$R/var/lib/hydra-update/state.json" || fail "R1: kernel 2 was cancelled for nothing"
kbin_ok "$ID2" "$K2" && mcopy -n -i "$I" ::/EFI/hydra/trial.efi "$T/tr" && cmp -s "$T/tr" "$K2/hydra.efi" || fail "R1: kernel 2's files after"
ok "R1: no room for kernel 3 even without kernel 2: refused, kernel 2 still staged and whole"
fill_to 45
$HU kernel-stage "$K3" > "$T/s7" 2>&1; tail -1 "$T/s7" | grep -q "STAGED $VER3" || fail "R1: kernel 3 not staged in kernel 2's room: $(tail -2 "$T/s7")"
[ "$(st 's["pending"]["id"]')" = "$ID3" ] && kbin_ok "$ID3" "$K3" || fail "R1: kernel 3 after"
grep -q "canceled $VER2 (replaced by $VER3; no room for both)" "$R/var/lib/hydra-update/state.json" || fail "R1: no replaced event"
ok "R1: room only without kernel 2: kernel 2 cancelled (event), kernel 3 staged"
mdel -i "$I" ::/fill.bin
$HU kernel-unstage >/dev/null

# 9b. Review 2 Q3/Q4: refresh steps (stand-ins): a refresh killed half way runs again; a step
# that keeps failing is one event, not one per APT run
RD=$R/usr/lib/hydra/update/refresh.d; rm -f "$RD"/*.sh
printf '#!/bin/bash\necho a done\n' > "$RD/10-a.sh"
printf '#!/bin/bash\n[ -e %s/failb ] && { echo "FAILED: b"; exit 1; }\necho b done\n' "$T" > "$RD/20-b.sh"
SD=$R/var/lib/hydra-update
rm -f "$SD/refresh-pending"; : > "$SD/refresh-running"
$HU refresh --after-apt >/dev/null
grep -q "refresh: 2 step(s), 0 failed" "$R/var/log/hydra-update.log" && [ ! -e "$SD/refresh-running" ] && [ ! -e "$SD/refresh-pending" ] \
    || fail "Q4: a refresh left running was not run again"
ok "Q4: refresh-running (a refresh stopped half way) counts as pending: run again"
touch "$T/failb"
for i in 1 2 3; do : > "$SD/refresh-pending"; $HU refresh --after-apt >/dev/null; done
[ -e "$SD/refresh-pending" ] || fail "Q3: a failed refresh is not pending any more"
[ "$(grep -o 'refresh-failed 20-b.sh' "$SD/state.json" | wc -l)" = 1 ] || fail "Q3: $(grep -o 'refresh-failed 20-b.sh' "$SD/state.json" | wc -l) events for one failing step"
rm -f "$T/failb"; $HU refresh --after-apt >/dev/null
[ ! -e "$SD/refresh-pending" ] && [ "$(st 's.get("refresh_failed")')" = "[]" ] || fail "Q3: after the step works again"
ok "Q3: a step failing three times: one event, pending kept; working again: cleared"

# 9. P1: setup's fingerprint check fails closed
G=$T/gnupg; mkdir -m 700 "$G"
for u in a b; do gpg --homedir "$G" --batch --passphrase '' --quick-gen-key "W28U esp-test $u <$u@test.invalid>" ed25519 sign never 2>/dev/null; done
FA=$(gpg --homedir "$G" --with-colons --list-keys a@test.invalid | awk -F: '/^fpr/ {print $10; exit}')
FB=$(gpg --homedir "$G" --with-colons --list-keys b@test.invalid | awk -F: '/^fpr/ {print $10; exit}')
gpg --homedir "$G" --armor --export a@test.invalid > "$T/a.asc"; gpg --homedir "$G" --armor --export a@test.invalid b@test.invalid > "$T/ab.asc"
gpgconf --homedir "$G" --kill gpg-agent 2>/dev/null || true
KR=$R/etc/apt/keyrings/hydra-archive.asc
rm -f "$KR" "$R/etc/apt/sources.list.d/hydra.sources"
$HU setup http://repo.invalid/ "$T/a.asc" "$FB" > "$T/k1" 2>&1 && fail "P1: a key with another fingerprint was taken"
grep -q "not $FB" "$T/k1" || fail "P1: no fingerprint message: $(cat "$T/k1")"
$HU setup http://repo.invalid/ "$T/ab.asc" "$FA" > "$T/k2" 2>&1 && fail "P1: a file with two keys was taken"
grep -q "holds 2 keys" "$T/k2" || fail "P1: no two-keys message: $(cat "$T/k2")"
HYDRA_UPDATE_GPG=/nonexistent/gpg $HU setup http://repo.invalid/ "$T/a.asc" "$FA" > "$T/k3" 2>&1 && fail "P1: taken without gpg"
grep -q "gpg could not read the key" "$T/k3" || fail "P1: no gpg message: $(cat "$T/k3")"
$HU setup http://repo.invalid/ "$T/a.asc" "0000$FA" > /dev/null 2>&1 && fail "P1: a 44-digit fingerprint was taken"
$HU setup http://repo.invalid/ "$T/a.asc" "" > "$T/k4" 2>&1 && fail "Q2: an empty fingerprint (setup URL KEY \$UNSET) was taken"
grep -q "40 hex digits" "$T/k4" || fail "Q2: no message: $(cat "$T/k4")"
[ -e "$KR" ] || [ -e "$R/etc/apt/sources.list.d/hydra.sources" ] && fail "P1: a refused setup wrote the keyring or the source"
$HU setup http://repo.invalid/ "$T/a.asc" "$FA" | grep -q "HYDRA-UPDATE SETUP OK" || fail "P1: the right key was refused"
cmp -s "$KR" "$T/a.asc" && grep -q "^Signed-By: /etc/apt/keyrings/hydra-archive.asc" "$R/etc/apt/sources.list.d/hydra.sources" || fail "P1: keyring/source after setup"
ok "P1: another fingerprint, two keys, no gpg, a bad fingerprint: refused, nothing written; the right key: set up"
echo "ESP-TEST OK"
