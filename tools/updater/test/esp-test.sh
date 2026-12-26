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
# (\hydra\live) or no EFI partition stages nothing. Ends with ESP-TEST OK.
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
  install) k=\${@: -1}; mcopy -o -i "$I" "\$k" ::/EFI/hydra/trial.efi && echo "HYDRA-TRIAL INSTALLED" ;;
  promote) mcopy -n -i "$I" ::/EFI/hydra/hydra.efi "$T/g" && mcopy -o -i "$I" "$T/g" ::/EFI/hydra/previous.efi \
           && mcopy -n -i "$I" ::/EFI/hydra/trial.efi "$T/t" && mcopy -o -i "$I" "$T/t" ::/EFI/hydra/hydra.efi \
           && mcopy -o -i "$I" "$T/t" ::/EFI/BOOT/BOOTX64.EFI && echo "HYDRA-TRIAL PROMOTED" ;;
  cancel) echo "hydra-trial: no trial at the next start" ;;
  log) echo "== \\\\logs\\\\boot001.txt"; echo "[trial] trial boot: (stand-in log)" ;;
esac
EOF
chmod +x "$T/hydra-trial"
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
echo "ESP-TEST OK"
