#!/bin/bash
# wave25 GL: the live stick's copy into RAM, tested in a VM (docs/live-toram.md).
#
#   toram_vm.sh NAME MEM [WORDS]        (in WSL, as root)
#
# Boots an overlay of a live stick image (BASE, default /opt/u2604/tmp/w25l/base-stick.img;
# only read) over USB, with this tree's EFI partition (kernel and boot files, made by
# build-image.sh espimg) and \hydra\options.txt holding WORDS (e.g. "toram=install"), a blank
# 32 GB SATA disk, MEM of RAM (12G, 6G, 3G). It notes when the copy and the desktop are done,
# then pulls the stick (QMP device_del) and checks that the session goes on:
#   - the Hydra console (Ctrl+Alt+F1): files read and programs started from the Linux root,
#     /run/hydra/toram;
#   - the desktop: Konsole started from the launcher after the pull (a screenshot);
#   - INSTALL=1 (instead of Konsole): the installer, started from the live window's button
#     (INSTALL_CLICK="X Y"), installs Hydra to the blank disk (the clicks of
#     scratch/inst6/instrep.sh), and the disk is checked for its pool.
# PULL=0 keeps the stick in. PULL_AT=P (a percentage): the stick is also pulled when the
# background copy reaches P %, put back GONE_S seconds later (a new drive on the same
# overlay), and the copy must go on to its end. KEEP_STICK=1 keeps the stick overlay
# ($W/NAME-stick.qcow2) after the run; REUSE_STICK=1 boots the one kept (only the EFI
# partition is written again). CONSOLE_CMD: a command for the Hydra console after the copy
# (e.g. to change the pool on the kept overlay; then KEEP_STICK=1 and PULL=0). Results: $OUT/NAME.log (serial log), NAME-*.png, NAME.result
# (one "key=value" per line: the times in seconds from QEMU's start), copied to
# RESULTS (default the tree's scratch/toram).
#
# Needs: the tree built (dist/x86_64/bootx64.efi, esp/bin; make build), the QEMU root
# /opt/u2604, one VM slot (vmslot).
set -u
NAME=${1:?name}; MEM=${2:-12G}; WORDS=${3:-}
R=/opt/u2604
HERE=$(cd "$(dirname "$0")" && pwd)
TREE=$(cd "$HERE/../.." && pwd)
CTREE=${TREE#$R}
W=${W:-/tmp/w25l}                       # work directory inside the QEMU root
BASE=${BASE:-$W/base-stick.img}
RESULTS=${RESULTS:-$TREE/scratch/toram}
PULL=${PULL:-1}
INSTALL=${INSTALL:-0}
PULL_AT=${PULL_AT:-}
GONE_S=${GONE_S:-60}
KEEP_STICK=${KEEP_STICK:-0}
REUSE_STICK=${REUSE_STICK:-0}
CONSOLE_CMD=${CONSOLE_CMD:-}
INSTALL_CLICK=${INSTALL_CLICK:-686 460}  # the live window's "Install Hydra" button (its place depends on its text)
# (INSTALL_CLICK_FULL: the same in full mode, default "686 486")
WAIT_DESKTOP=${WAIT_DESKTOP:-900}       # longest wait for the desktop (s)
WAIT_COPY=${WAIT_COPY:-1200}            # longest wait for a background copy after it (s)
mkdir -p "$RESULTS"
say() { echo "[toram-vm $NAME] $(date +%T) $*"; }

# The QEMU root's mounts
mountpoint -q $R/proc || mount -t proc proc $R/proc
for m in sys dev dev/pts; do mountpoint -q $R/$m || mount --bind /$m $R/$m; done
for m in c d e; do [ -d /mnt/$m ] && { mkdir -p $R/mnt/$m; mountpoint -q $R/mnt/$m || mount --bind /mnt/$m $R/mnt/$m; }; done
[ -f "$R$BASE" ] || { say "no base stick $BASE"; exit 1; }
mkdir -p "$R$W/work" "$R$W/out" "$R$W/ctl-$NAME" "$R$W/shots"
rm -f "$R$W/ctl-$NAME"/*

# The EFI partition of this tree (made again when the kernel is newer), the words in it
ESP=$R$W/work/esp-test.img
if [ ! -f "$ESP" ] || [ "$TREE/dist/x86_64/bootx64.efi" -nt "$ESP" ] || [ -n "$(find "$TREE/esp/bin" -newer "$ESP" -print -quit)" ]; then
    say "making the EFI partition"
    WORK=$W/work OUT=$W/out MEMTEST=0 bash "$TREE/tools/build-image/build-image.sh" espimg > "$R$W/out/espimg.txt" 2>&1 || { say "espimg failed"; tail "$R$W/out/espimg.txt"; exit 1; }
fi
cp "$ESP" "$R$W/work/esp-$NAME.img"
printf '# toram_vm.sh %s\r\n%s\r\n' "$NAME" "$WORDS" > "$R$W/work/options-$NAME.txt"
mcopy -o -i "$R$W/work/esp-$NAME.img" "$R$W/work/options-$NAME.txt" ::/hydra/options.txt
rm -f "$R$W/work/options-$NAME.txt"

LOG=$R$W/out/$NAME.log
RES=$R$W/out/$NAME.result
: > "$RES"
note() { echo "$1=$2" >> "$RES"; say "$1=$2"; }
note mem "$MEM"; note words "${WORDS:-none}"
rm -f "$LOG" "$R$W/qmp-$NAME.sock"
STICK=$W/$NAME-stick.qcow2; DISK=$W/$NAME-disk.qcow2
if [ "$REUSE_STICK" = 1 ]; then
    [ -f "$R$STICK" ] || { say "no kept stick $STICK"; exit 1; }
    MKSTICK=":"
else
    MKSTICK="rm -f $STICK; qemu-img create -q -f qcow2 -F raw -b $BASE $STICK"
fi
chroot $R /bin/bash -c "rm -f $DISK $W/$NAME-vars.fd
    $MKSTICK
    qemu-io -f qcow2 -c 'write -q -s $W/work/esp-$NAME.img 1048576 536870912' $STICK
    qemu-img create -q -f qcow2 $DISK 32G" || { say "overlay failed"; exit 1; }
rm -f "$R$W/work/esp-$NAME.img"

# The VM (in a VM slot), in control mode: steps are files in ctl-NAME
cp "$TREE/tools/hydra_run.py" "$TREE/tools/ppm2png.py" "$R$W/"
T0=$(date +%s)
chroot $R /usr/local/bin/vmslot /bin/bash -c "cd $W && HYDRA_QEMU_EXTRA='-drive if=none,id=stk,format=qcow2,file=$STICK -device usb-storage,bus=xhci.0,drive=stk,id=stick,removable=on,serial=HYDRASTICK0001 -qmp unix:$W/qmp-$NAME.sock,server,nowait' timeout 5400 python3 hydra_run.py --accel kvm --smp 2 --mem $MEM --shared-host --usb --no-cd --disk $DISK --disk-bus ahci --efivars $W/$NAME-vars.fd --log $W/out/$NAME.log --no-cancel --login= --boot-wait 300 --wait 3000 --control $W/ctl-$NAME > $W/out/$NAME.harness.txt 2>&1" &
VMPID=$!
# (the slot may be busy: the clock starts when QEMU writes its log)
for i in $(seq 1 3600); do [ -s "$LOG" ] && break; kill -0 $VMPID 2>/dev/null || break; sleep 1; done
T0=$(date +%s)
since() { echo $(( $(date +%s) - T0 )); }
clean() { tr -d '\000\r' < "$LOG"; }
has() { clean | grep -aqE "$1"; }
# QMP commands (JSON, one per argument) to the VM; their answers on stdout
qmp() {
    chroot $R python3 - "$W/qmp-$NAME.sock" "$@" <<'PYQ'
import json, socket, sys
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); f = s.makefile('rwb'); f.readline()
for c in [{'execute': 'qmp_capabilities'}] + [json.loads(a) for a in sys.argv[2:]]:
    f.write(json.dumps(c).encode() + b'\r\n'); f.flush()
    while True:
        l = json.loads(f.readline())
        if 'event' not in l:
            break
    print(json.dumps(l))
PYQ
}

# Steps into the running VM (kde_ctl.sh's way): STEP... ; "shot X" saves X.png
ctl() {
    local n; n=$(date +%s%N); local f=$R$W/ctl-$NAME/$n
    local shots=() s
    : > "$f.tmp"
    for s in "$@"; do
        if [[ $s == shot\ * ]]; then shots+=("${s#shot }"); echo "!screendump $W/shots/$NAME-${s#shot }.ppm" >> "$f.tmp"; echo "~1" >> "$f.tmp"
        else echo "$s" >> "$f.tmp"; fi
    done
    mv "$f.tmp" "$f.cmd"
    for i in $(seq 1 1200); do [ -e "$f.done" ] && break; kill -0 $VMPID 2>/dev/null || return 1; sleep 0.5; done
    for s in "${shots[@]}"; do
        timeout 60 chroot $R python3 $W/ppm2png.py $W/shots/$NAME-$s.ppm $W/shots/$NAME-$s.png >/dev/null 2>&1 && cp "$R$W/shots/$NAME-$s.png" "$RESULTS/" && rm -f "$R$W/shots/$NAME-$s.ppm"
    done
}

# What zfs-server chose and when the copy and the desktop are done
desk=""; copied=""
for i in $(seq 1 $WAIT_DESKTOP); do
    kill -0 $VMPID 2>/dev/null || break
    [ -z "$copied" ] && has "toram: (Full|Install) copy done|toram: the background copy is done" && { copied=$(since); note copy_done_s "$copied"; }
    [ -z "$desk" ] && has "session [0-9]+ \(live, user\) is active" && { desk=$(since); note login_s "$desk"; }
    [ -n "$desk" ] && break
    sleep 1
done
[ -n "$desk" ] || { note result "NO-DESKTOP"; ctl "shot nodesk" "quit"; wait; cp "$LOG" "$RESULTS/$NAME.log"; exit 1; }
# The desktop: screenshots 30, 60, 90 and 120 s after the login (the live notice comes
# 15 s after the login once Plasma is up; its log says when, see the console check)
for t in 30 60 90 120; do
    while [ "$(since)" -lt $((desk + t)) ]; do sleep 1; done
    ctl "shot desk$t"
done
note shots_end_s "$(since)"
ctl "shot desktop"
clean | grep -a "toram\]\|\[zfs-server\] toram" | head -40 | sed 's/^/  /'
mode=$(clean | sed -n 's/.*\[toram\] live session: mode \([a-z]*\) (\([a-z -]*\)).*/\1 \2/p' | tail -1)
note mode "$mode"
# A background copy: wait for its end
if [ -z "$copied" ] && has "toram: copying in the background"; then
    if [ -n "$PULL_AT" ]; then
        # Pulled at PULL_AT % of the copy, put back GONE_S s later
        for i in $(seq 1 $WAIT_COPY); do
            has "Copying Hydra into memory: .* \\($PULL_AT %\\)" && break
            has "toram: the background copy is done|given up" && break
            sleep 1
        done
        qmp '{"execute":"device_del","arguments":{"id":"stick"}}' && note early_pull_s "$(since)"
        sleep 20
        ctl "shot gone-notice"
        ctl "%ctrl-alt-f1" "~3" "linux chroot /ubuntu /usr/bin/bash -c \"echo GONE-CHK-BEGIN; cat /run/hydra/toram; echo GONE-CHK-END\"" "~8" "%ctrl-alt-f2" "~3"
        sleep $GONE_S
        clean | sed -n '/^GONE-CHK-BEGIN/,/^GONE-CHK-END/p' | tail -20 | sed 's/^/  /'
        clean | sed -n '/^GONE-CHK-BEGIN/,/^GONE-CHK-END/p' | grep -q "^stick_gone=1" && note gone_seen ok || note gone_seen FAILED
        has "toram: the background copy waits for the USB stick" && note gone_logged ok || note gone_logged FAILED
        qmp "{\"execute\":\"human-monitor-command\",\"arguments\":{\"command-line\":\"drive_add 0 if=none,id=stk2,format=qcow2,file=$STICK\"}}" \
            '{"execute":"device_add","arguments":{"driver":"usb-storage","bus":"xhci.0","drive":"stk2","id":"stick","removable":true,"serial":"HYDRASTICK0001"}}' && note reinserted_s "$(since)"
    fi
    for i in $(seq 1 $WAIT_COPY); do
        has "toram: the background copy is done|toram: the background copy is given up" && break
        kill -0 $VMPID 2>/dev/null || break
        sleep 1
    done
    has "toram: the background copy is done" && { copied=$(since); note copy_done_s "$copied"; }
    sleep 8
    ctl "shot notice"
fi
clean | grep -a "\[zfs-server\] toram: .*done\|given up\|waits for\|is back\|\[toram\]" | tail -10 | sed 's/^/  /'
if [ -n "$CONSOLE_CMD" ]; then
    ctl "%ctrl-alt-f1" "~3" "$CONSOLE_CMD" "~20" "%ctrl-alt-f2" "~3"
    sleep 30
fi

if [ "$PULL" = 1 ]; then
    chroot $R python3 -c "
import socket,json
s=socket.socket(socket.AF_UNIX); s.connect('$W/qmp-$NAME.sock'); f=s.makefile('rwb'); f.readline()
for c in [{'execute':'qmp_capabilities'},{'execute':'device_del','arguments':{'id':'stick'}}]:
    f.write(json.dumps(c).encode()+b'\r\n'); f.flush(); print(f.readline().decode().strip())
" && note pulled_s "$(since)"
    sleep 20
fi

# The console: files and programs of the Linux root after the pull
ctl "%ctrl-alt-f1" "~3" "linux chroot /ubuntu /usr/bin/bash -c \"echo TORAM-CHK-BEGIN; cat /run/hydra/toram; ls /usr/bin | wc -l; md5sum /usr/bin/dolphin /usr/lib/x86_64-linux-gnu/libQt6Widgets.so.6 | cut -c1-12; python3 -c 'print(6*7)'; QT_QPA_PLATFORM=offscreen /usr/bin/konsole --version; cut -d. -f1 /proc/uptime; date +%T; cat /home/live/.cache/hydra-live-hint.log; echo TORAM-CHK-END\"" "~25" "shot console"
chk=$(clean | sed -n '/^TORAM-CHK-BEGIN/,/^TORAM-CHK-END/p' | tail -30)
echo "$chk" | sed 's/^/  /'
# (python3 is in the install set; dolphin, Qt Widgets and konsole only in a full copy)
echo "$chk" | grep -q "^42$" && note console_python ok || note console_python FAILED
[ "$(echo "$chk" | grep -cE '^[0-9a-f]{12}$')" = 2 ] && note console_files ok || note console_files FAILED
echo "$chk" | grep -qi "^konsole [0-9]" && note console_konsole ok || note console_konsole FAILED
# Back to the desktop (the session's terminal), Konsole from the launcher
ctl "%ctrl-alt-f2" "~5" "shot back"
[ "$INSTALL" = 1 ] || ctl "%alt-f1" "~4" "@konsole" "~3" "%ret" "~20" "shot konsole" "@echo the stick is gone; ls /usr/share | wc -l" "%ret" "~4" "shot konsole2"

if [ "$INSTALL" = 1 ]; then
    # The installer (from the "You are trying Hydra" window's button, or the desktop's icon)
    # through to its end: two read-back passes over the copy on the SATA disk
    ctl "shot before-install"
    # w26-d: in full mode the window's text is a line longer: its button sits lower (a click
    # at the install-mode place hit the text, and the installer seemed not to start)
    CLICK=$INSTALL_CLICK
    has "live session: mode full" && CLICK=${INSTALL_CLICK_FULL:-686 486}
    ctl ">click $CLICK" "~20" ">click 1018 682" "~3" ">click 1018 682" "~3" ">click 1018 682" "~4" ">click 444 623" "~2" ">click 1018 682" "~4" \
        ">click 810 204" "@Test User" ">click 810 326" "@hydra123" ">click 810 386" "@hydra123" "~1" ">click 1018 682" "~4" "shot summary" ">click 1018 682" "~60"
    t=$(since)
    for i in $(seq 1 240); do [ "$(clean | grep -ac "4096 reads + 0 writes")" -ge 2 ] && break; kill -0 $VMPID 2>/dev/null || break; sleep 10; done
    ctl "~20" "shot installed"
    if [ "$(clean | grep -ac "4096 reads + 0 writes")" -ge 2 ]; then note install ok; note install_s $(( $(since) - t )); else note install FAILED; fi
fi
ctl "shot end" "quit"
wait $VMPID 2>/dev/null
note end_s "$(since)"
if [ "$INSTALL" = 1 ]; then
    # The installed disk holds Hydra's pool partition (GPT type of LAYOUT.md)
    chroot $R /bin/bash -c "rm -f $W/$NAME-gpt.raw; qemu-img dd -f qcow2 -O raw bs=512 count=34 if=$DISK of=$W/$NAME-gpt.raw && python3 -c \"import sys,uuid; d=open(sys.argv[1],'rb').read(); print(d.count(uuid.UUID('7685A0B8-DF41-47EB-AF4F-02CE6FB01879').bytes_le))\" $W/$NAME-gpt.raw; rm -f $W/$NAME-gpt.raw" > "$R$W/out/$NAME.gpt" 2>&1
    note installed_pool_partitions "$(cat "$R$W/out/$NAME.gpt")"
fi
[ "$KEEP_STICK" = 1 ] && KS="" || KS=$STICK
chroot $R /bin/bash -c "rm -f $KS $DISK $W/$NAME-vars.fd $W/qmp-$NAME.sock"
rm -rf "$R$W/ctl-$NAME"
cp "$LOG" "$RESULTS/$NAME.log"; cp "$RES" "$RESULTS/$NAME.result"
say "done: $(tr '\n' ' ' < "$RES")"
